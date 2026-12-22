use super::lifecycle::LifecycleHandlers;
use crate::{
    Result,
    arch::NativeArch,
    elf::{ElfRelEntry, ElfRelType, ElfSymbol, SymbolEntry, SymbolTableView},
    image::{ElfCore, ModuleInstanceId, RawDynamic},
    lazy::LazyValues,
    memory::{HostRegion, ImageMemory, RegionAccess, VmAddr},
    relocation::{BindingDeps, BindingEffect, RelocationArch, SymbolResolver},
    tls::{TlsDescBinding, TlsResolver},
};

enum RelocationBinding<'a, Arch: RelocationArch> {
    Dynamic(&'a SymbolResolver<'a, Arch>, &'a mut BindingDeps),
    #[cfg(feature = "object")]
    Object,
}

/// Context passed to relocation observer hooks.
///
/// This struct provides access to the relocation entry, the module being relocated,
/// and the symbol referenced by the relocation.
pub struct RelocationEvent<
    'a,
    D: Send + Sync + 'static,
    Arch: RelocationArch = NativeArch,
    R: RegionAccess = HostRegion,
    Tls: TlsResolver<Arch> = (),
> {
    core: &'a ElfCore<D, Arch, R, Tls>,
    rel: &'a ElfRelType<Arch>,
    place: VmAddr,
    memory: &'a dyn ImageMemory,
    binding: RelocationBinding<'a, Arch>,
    symbols: SymbolTableView<'a, Arch::Layout>,
    pub(crate) tls_descriptor: Option<&'a TlsDescBinding>,
}

impl<'a, D: Send + Sync + 'static, Arch: RelocationArch, R: RegionAccess, Tls: TlsResolver<Arch>>
    RelocationEvent<'a, D, Arch, R, Tls>
{
    #[inline]
    pub(crate) const fn dynamic(
        core: &'a ElfCore<D, Arch, R, Tls>,
        rel: &'a ElfRelType<Arch>,
        place: VmAddr,
        memory: &'a dyn ImageMemory,
        resolver: &'a SymbolResolver<'a, Arch>,
        bindings: &'a mut BindingDeps,
        symbols: SymbolTableView<'a, Arch::Layout>,
    ) -> Self {
        Self {
            core,
            rel,
            place,
            memory,
            binding: RelocationBinding::Dynamic(resolver, bindings),
            symbols,
            tls_descriptor: None,
        }
    }

    #[cfg(feature = "object")]
    pub(crate) fn object(
        core: &'a ElfCore<D, Arch, R, Tls>,
        rel: &'a ElfRelType<Arch>,
        place: VmAddr,
        memory: &'a dyn ImageMemory,
        symbols: SymbolTableView<'a, Arch::Layout>,
    ) -> Self {
        Self {
            core,
            rel,
            place,
            memory,
            binding: RelocationBinding::Object,
            symbols,
            tls_descriptor: None,
        }
    }

    /// Access the relocation entry.
    #[inline]
    pub fn rel(&self) -> &ElfRelType<Arch> {
        self.rel
    }

    /// Returns the target VM address of the relocation field.
    /// Object-file offsets are relative to the relocated target section.
    #[inline]
    pub const fn place(&self) -> VmAddr {
        self.place
    }

    /// Returns the memory used to apply this relocation, including init-only object sections.
    #[inline]
    pub fn memory(&self) -> &'a dyn ImageMemory {
        self.memory
    }

    /// Access the core component where the relocation appears.
    #[inline]
    pub const fn core(&self) -> &ElfCore<D, Arch, R, Tls> {
        self.core
    }

    /// Binds the current relocation's symbol and returns its runtime address.
    ///
    /// Returns `None` for symbol index zero or a missing definition. An unresolved
    /// weak symbol has address zero. Lookup and address resolution errors propagate.
    /// Dynamic images use the active lookup order and record the selected provider
    /// without re-entering the observer. Objects reuse the address bound before
    /// their relocation callbacks.
    #[inline]
    pub fn bind_symbol(&mut self) -> Result<Option<VmAddr>> {
        let index = self.rel.r_symbol();
        if index == 0 {
            return Ok(None);
        }
        match &mut self.binding {
            #[cfg(feature = "object")]
            RelocationBinding::Object => Ok(Some(
                self.symbols.object_symbol_addr(self.memory.base(), index),
            )),
            RelocationBinding::Dynamic(resolver, bindings) => {
                let binding = resolver.lookup(self.core, self.symbols, index);
                let (addr, effect) = binding.resolve(&**self.core)?;
                bindings.record(&self.core.state, effect);
                Ok(addr)
            }
        }
    }

    /// Returns values supplied by the lazy binder, when active.
    #[inline]
    pub fn lazy(&self) -> Option<LazyValues> {
        self.core.inner.runtime.lazy_values()
    }

    /// Returns the symbol referenced by this relocation, if any.
    #[inline]
    pub fn symbol(&self) -> Option<SymbolEntry<'a, Arch::Layout>> {
        let r_sym = self.rel.r_symbol();
        (r_sym != 0).then(|| self.symbols.entry(r_sym))
    }
}

/// Ordinary symbol relocation binding event.
///
/// Observers may inspect the requested symbol and override the resolved address.
pub struct SymbolBindingEvent<
    'a,
    D: Send + Sync + 'static,
    Arch: RelocationArch = NativeArch,
    R: RegionAccess = HostRegion,
    Tls: TlsResolver<Arch> = (),
> {
    core: &'a ElfCore<D, Arch, R, Tls>,
    rel: Option<&'a ElfRelType<Arch>>,
    symbol: &'a ElfSymbol<Arch::Layout>,
    symbol_name: &'a [u8],
    resolved: Option<(VmAddr, BindingEffect)>,
}

impl<'a, D: Send + Sync + 'static, Arch: RelocationArch, R: RegionAccess, Tls: TlsResolver<Arch>>
    SymbolBindingEvent<'a, D, Arch, R, Tls>
{
    #[inline]
    pub(crate) fn new(
        core: &'a ElfCore<D, Arch, R, Tls>,
        rel: Option<&'a ElfRelType<Arch>>,
        symbol: &'a ElfSymbol<Arch::Layout>,
        symbol_name: &'a [u8],
        resolved: Option<VmAddr>,
        effect: BindingEffect,
    ) -> Self {
        Self {
            core,
            rel,
            symbol,
            symbol_name,
            resolved: resolved.map(|addr| (addr, effect)),
        }
    }

    /// Returns the image core associated with this binding.
    #[inline]
    pub const fn core(&self) -> &'a ElfCore<D, Arch, R, Tls> {
        self.core
    }

    /// Returns the relocation entry that requested this binding, when the
    /// binding is tied to one concrete relocation.
    #[inline]
    pub const fn rel(&self) -> Option<&ElfRelType<Arch>> {
        self.rel
    }

    /// Returns the symbol table entry referenced by the relocation.
    #[inline]
    pub const fn symbol(&self) -> &ElfSymbol<Arch::Layout> {
        self.symbol
    }

    /// Returns the symbol name referenced by the relocation.
    #[inline]
    pub const fn symbol_name(&self) -> &'a [u8] {
        self.symbol_name
    }

    /// Returns the currently resolved address, if any.
    #[inline]
    pub fn resolved_addr(&self) -> Option<VmAddr> {
        self.resolved.map(|(addr, _)| addr)
    }

    /// Returns the selected provider, if the binding depends on a module.
    #[inline]
    pub fn provider(&self) -> Option<ModuleInstanceId> {
        self.resolved.and_then(|(_, effect)| effect.provider)
    }

    /// Replaces the binding with an externally managed address.
    ///
    /// This clears the original dependency. Keep the address valid for the
    /// lifetime of the image, or use [`Self::set_binding`] for a module provider.
    #[inline]
    pub fn set_resolved_addr(&mut self, addr: VmAddr) {
        self.resolved = Some((addr, BindingEffect::default()));
    }

    /// Replaces the address and records the module that supplies it.
    ///
    /// [`crate::Linker`] validates the provider at publication. Standalone
    /// relocation requires the caller to keep the provider alive.
    #[inline]
    pub fn set_binding(&mut self, addr: VmAddr, provider: ModuleInstanceId) {
        self.resolved = Some((addr, BindingEffect::from_provider(provider)));
    }

    /// Clears the binding and its dependency.
    #[inline]
    pub fn clear_resolved_addr(&mut self) {
        self.resolved = None;
    }

    pub(crate) fn finish(self, bindings: &mut BindingDeps) -> Option<VmAddr> {
        let (addr, effect) = self.resolved?;
        bindings.record(&self.core.state, effect);
        Some(addr)
    }
}

/// Image-specific data available after relocation and before initialization.
pub enum RelocatedImage<
    'a,
    D: Send + Sync + 'static,
    Arch: RelocationArch = NativeArch,
    R: RegionAccess = HostRegion,
    Tls: TlsResolver<Arch> = (),
> {
    /// The dynamic image, including its dynamic section and program headers.
    Dynamic(&'a RawDynamic<D, Arch, R, Tls>),
    /// Relocated sections, symbols, and export overrides for an `ET_REL` object.
    #[cfg(feature = "object")]
    Object(super::RelocatedObject<'a, Arch::Layout, R>),
}

/// A relocated image before initialization and final memory protection.
///
/// Use [`Self::lifecycle_mut`] for either image kind. Match [`Self::image_mut`]
/// to inspect the dynamic section or customize object exports.
pub struct RelocatedEvent<
    'a,
    D: Send + Sync + 'static,
    Arch: RelocationArch = NativeArch,
    R: RegionAccess = HostRegion,
    Tls: TlsResolver<Arch> = (),
> {
    core: &'a ElfCore<D, Arch, R, Tls>,
    lifecycle: &'a mut LifecycleHandlers,
    image: RelocatedImage<'a, D, Arch, R, Tls>,
}

impl<'a, D: Send + Sync + 'static, Arch: RelocationArch, R: RegionAccess, Tls: TlsResolver<Arch>>
    RelocatedEvent<'a, D, Arch, R, Tls>
{
    #[inline]
    pub(crate) fn new(
        core: &'a ElfCore<D, Arch, R, Tls>,
        lifecycle: &'a mut LifecycleHandlers,
        image: RelocatedImage<'a, D, Arch, R, Tls>,
    ) -> Self {
        Self {
            core,
            lifecycle,
            image,
        }
    }

    /// Returns the image core. Object exports are installed after this callback.
    #[inline]
    pub const fn core(&self) -> &'a ElfCore<D, Arch, R, Tls> {
        self.core
    }

    /// Returns the base address of the core mapping.
    #[inline]
    pub fn base(&self) -> VmAddr {
        self.core.segments().base()
    }

    /// Returns the data specific to this image kind.
    #[inline]
    pub fn image_mut(&mut self) -> &mut RelocatedImage<'a, D, Arch, R, Tls> {
        &mut self.image
    }

    /// Returns the initialization and finalization configuration for this image.
    #[inline]
    pub fn lifecycle_mut(&mut self) -> &mut LifecycleHandlers {
        self.lifecycle
    }
}
