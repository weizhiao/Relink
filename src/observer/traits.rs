use super::{AfterLoadEvent, BeforeLoadEvent, RelocatedEvent, RelocationEvent, SymbolBindingEvent};
use crate::{
    Result, arch::NativeArch, memory::RegionAccess, relocation::RelocationArch, tls::TlsResolver,
};
#[cfg(feature = "object")]
use crate::{elf::ElfSection, object::SectionPlacement};
use alloc::boxed::Box;

/// Result of a relocation hook.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandleResult {
    /// The handler did not process this relocation.
    Unhandled,
    /// The handler processed this relocation.
    Handled,
}

impl HandleResult {
    /// Returns whether the handler left the relocation for the next stage.
    #[inline]
    pub const fn is_unhandled(self) -> bool {
        matches!(self, Self::Unhandled)
    }
}

/// Event hook for images as they are loaded.
pub trait LoadObserver<D: Send + Sync + 'static = (), Arch: RelocationArch = NativeArch> {
    /// Called before mapping a file, once its program headers or object sections are available.
    #[inline]
    fn on_before_load(&mut self, _event: BeforeLoadEvent<'_, D, Arch::Layout>) -> Result<()> {
        Ok(())
    }

    /// Chooses the placement of each `ET_REL` section in table order, before
    /// addresses are assigned. This includes any GOT and PLT sections added by the loader.
    #[cfg(feature = "object")]
    #[inline]
    fn section_placement(
        &mut self,
        _section: ElfSection<'_, Arch::Layout>,
    ) -> Result<SectionPlacement> {
        Ok(SectionPlacement::Default)
    }

    /// Called once for each image after mapping and parsing, before any relocation.
    #[inline]
    fn on_after_load<R: RegionAccess, Tls: TlsResolver<Arch>>(
        &mut self,
        _event: AfterLoadEvent<'_, D, Arch, R, Tls>,
    ) -> Result<()> {
        Ok(())
    }
}

/// Hooks for inspecting or overriding symbol bindings, relocations and lifecycle handlers.
pub trait RelocationObserver<Arch: RelocationArch = NativeArch> {
    /// Runs before each dynamic, PLT or object relocation. Returning
    /// [`HandleResult::Handled`] skips the remaining handlers for that entry.
    /// Bulk RELR and counted relative relocations bypass this hook.
    #[inline]
    fn on_relocation_pre<D: Send + Sync + 'static, R: RegionAccess, Tls: TlsResolver<Arch>>(
        &mut self,
        _ctx: &mut RelocationEvent<'_, D, Arch, R, Tls>,
    ) -> Result<HandleResult> {
        Ok(HandleResult::Unhandled)
    }

    /// Handles dynamic entries left unresolved after any architecture fallback.
    /// Dynamic handler errors propagate directly. For objects, this hook runs
    /// when the backend returns an error.
    ///
    /// Return [`HandleResult::Handled`] to accept a replacement and continue.
    #[inline]
    fn on_relocation_post<D: Send + Sync + 'static, R: RegionAccess, Tls: TlsResolver<Arch>>(
        &mut self,
        _ctx: &mut RelocationEvent<'_, D, Arch, R, Tls>,
    ) -> Result<HandleResult> {
        Ok(HandleResult::Unhandled)
    }

    /// For dynamic images, runs at each eager GOT, symbolic or PLT binding.
    /// TLS, COPY and first-use lazy resolution bypass this hook.
    ///
    /// For objects, runs once per undefined symbol being bound, before
    /// individual relocations are processed.
    #[inline]
    fn on_symbol_binding<D: Send + Sync + 'static, R: RegionAccess, Tls: TlsResolver<Arch>>(
        &mut self,
        _event: &mut SymbolBindingEvent<'_, D, Arch, R, Tls>,
    ) -> Result<()> {
        Ok(())
    }

    /// Runs once after relocation, before initialization and final protections.
    /// Adjust lifecycle handlers here or override object exports before installation.
    #[inline]
    fn on_relocated<D: Send + Sync + 'static, R: RegionAccess, Tls: TlsResolver<Arch>>(
        &mut self,
        _event: RelocatedEvent<'_, D, Arch, R, Tls>,
    ) -> Result<()> {
        Ok(())
    }
}

impl<D: Send + Sync + 'static, Arch: RelocationArch> LoadObserver<D, Arch> for () {}

impl<Arch: RelocationArch> RelocationObserver<Arch> for () {}

macro_rules! impl_observer_forwarding {
    ($($wrapper:ty),+ $(,)?) => {
        $(
            impl<D, Arch, O> LoadObserver<D, Arch> for $wrapper
            where
                D: Send + Sync + 'static,
                Arch: RelocationArch,
                O: LoadObserver<D, Arch> + ?Sized,
            {
                #[inline]
                fn on_before_load(&mut self, event: BeforeLoadEvent<'_, D, Arch::Layout>) -> Result<()> {
                    (**self).on_before_load(event)
                }

                #[cfg(feature = "object")]
                #[inline]
                fn section_placement(
                    &mut self,
                    section: ElfSection<'_, Arch::Layout>,
                ) -> Result<SectionPlacement> {
                    (**self).section_placement(section)
                }

                #[inline]
                fn on_after_load<R: RegionAccess, Tls: TlsResolver<Arch>>(
                    &mut self,
                    event: AfterLoadEvent<'_, D, Arch, R, Tls>,
                ) -> Result<()> {
                    (**self).on_after_load(event)
                }
            }

            impl<Arch, O> RelocationObserver<Arch> for $wrapper
            where
                Arch: RelocationArch,
                O: RelocationObserver<Arch> + ?Sized,
            {
                #[inline]
                fn on_relocation_pre<D: Send + Sync + 'static, R: RegionAccess, Tls: TlsResolver<Arch>>(
                    &mut self,
                    ctx: &mut RelocationEvent<'_, D, Arch, R, Tls>,
                ) -> Result<HandleResult> {
                    (**self).on_relocation_pre(ctx)
                }

                #[inline]
                fn on_relocation_post<D: Send + Sync + 'static, R: RegionAccess, Tls: TlsResolver<Arch>>(
                    &mut self,
                    ctx: &mut RelocationEvent<'_, D, Arch, R, Tls>,
                ) -> Result<HandleResult> {
                    (**self).on_relocation_post(ctx)
                }

                #[inline]
                fn on_symbol_binding<D: Send + Sync + 'static, R: RegionAccess, Tls: TlsResolver<Arch>>(
                    &mut self,
                    event: &mut SymbolBindingEvent<'_, D, Arch, R, Tls>,
                ) -> Result<()> {
                    (**self).on_symbol_binding(event)
                }

                #[inline]
                fn on_relocated<D: Send + Sync + 'static, R: RegionAccess, Tls: TlsResolver<Arch>>(
                    &mut self,
                    event: RelocatedEvent<'_, D, Arch, R, Tls>,
                ) -> Result<()> {
                    (**self).on_relocated(event)
                }
            }
        )+
    };
}

impl_observer_forwarding!(&mut O, Box<O>);
