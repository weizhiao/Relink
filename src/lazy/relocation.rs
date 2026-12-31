//! Internal installation and relocation of lazy PLT entries.

use super::{LazyBinder, LazyPlacement, LazyRuntime, LazySetup};
use crate::{
    ByteRepr, LazyBindingError, RelocationError, Result,
    elf::{ElfLayout, ElfRelEntry, ElfWord},
    image::{ModuleScope, RawDynamic},
    logging,
    memory::{ImageMemory, ImageMemoryExt, RegionAccess, VmAddr, VmOffset},
    relocation::{BindingMode, RelocateArgs, RelocationArch},
    tls::TlsResolver,
};
use core::mem::size_of;

impl<D: Send + Sync + 'static, Arch: RelocationArch, R: RegionAccess, Tls: TlsResolver<Arch>>
    RawDynamic<D, Arch, R, Tls>
{
    pub(crate) fn prepare_lazy_binding<B: LazyBinder<Arch> + ?Sized>(
        &self,
        args: &RelocateArgs<'_, Arch, B>,
        scope: &ModuleScope<Arch>,
    ) -> Result<bool> {
        let plt = &self.relocation().plt;
        match args.binding {
            BindingMode::Eager => return Ok(false),
            BindingMode::Default if !self.allows_lazy_binding() || plt.is_empty() => {
                return Ok(false);
            }
            _ => {}
        }
        let Some(jump_slot) = Arch::JUMP_SLOT else {
            args.binding.check_lazy_support(false)?;
            return Ok(false);
        };
        let setup = args
            .lazy_binder
            .prepare(LazyRuntime::new(&self.inner.runtime))?;
        // Explicit lazy binding always requires a compatible binder, even
        // when this image has no jump slots and can keep full RELRO.
        args.binding.check_lazy_support(setup.is_some())?;
        let Some(setup) = setup else { return Ok(false) };
        if !plt.iter().any(|rel| rel.r_type() == jump_slot) {
            return Ok(false);
        }

        logging::debug!("Using lazy binding for {}", self.name().escape_ascii());
        self.install_plt(&setup)?;
        // Relocation callbacks and constructors may already call through the PLT.
        self.inner.runtime.set_lazy(
            setup,
            scope.downgrade(args.global.as_ref()),
            args.linker,
            args.lookup_order,
        );
        Ok(true)
    }

    fn install_plt(&self, setup: &LazySetup) -> Result<()> {
        if let LazyPlacement::Slots { context, resolver } = Arch::LAZY_BINDING {
            let values = setup.values();
            let word_size = size_of::<<Arch::Layout as ElfLayout>::Word>();
            let got_plt = self.got_plt().ok_or(RelocationError::LazyBinding(
                LazyBindingError::MissingGotPlt,
            ))?;
            let context_slot = got_plt + VmOffset::new(context * word_size);
            let resolver_slot = got_plt + VmOffset::new(resolver * word_size);
            let context = <Arch::Layout as ElfLayout>::Word::from_usize(values.context().get());
            let resolver = <Arch::Layout as ElfLayout>::Word::from_usize(values.resolver().get());
            unsafe {
                self.segments().write_value(context_slot, context)?;
                self.segments().write_value(resolver_slot, resolver)?;
            }
        }
        Ok(())
    }
}

pub(crate) fn rebase_jump_slot<Arch, Memory>(memory: &Memory, place: VmAddr) -> Result<()>
where
    Arch: RelocationArch,
    Memory: ImageMemory,
    <Arch::Layout as ElfLayout>::Word: ByteRepr,
{
    let base = memory.base();
    unsafe {
        memory.update_value(place, |word: <Arch::Layout as ElfLayout>::Word| {
            <Arch::Layout as ElfLayout>::Word::from_usize(
                (base + VmOffset::new(word.to_usize())).get(),
            )
        })
    }
}
