use super::lifecycle::LifecycleHandlers;
use crate::{
    Result,
    arch::NativeArch,
    elf::{ElfRelEntry, ElfRelType, ElfSymbol, SymbolEntry, SymbolTableView},
    image::{ElfCore, ModuleInstanceId},
    input::Path,
    lazy::LazyValues,
    memory::{HostRegion, ImageMemory, RegionAccess, VmAddr},
    relocation::{BindingDeps, BindingEffect, RelocationArch, SymbolCache, SymbolResolver},
    tls::{TlsDescBinding, TlsResolver},
};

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
    resolver: &'a SymbolResolver<'a, Arch>,
    bindings: &'a mut BindingDeps,
    symbols: SymbolTableView<'a, Arch::Layout>,
    pub(crate) tls_descriptor: Option<&'a TlsDescBinding>,
}

impl<'a, D: Send + Sync + 'static, Arch: RelocationArch, R: RegionAccess, Tls: TlsResolver<Arch>>
    RelocationEvent<'a, D, Arch, R, Tls>
{
    /// Construct a new `RelocationEvent`.
    #[inline]
    pub(crate) const fn new(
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
            resolver,
            bindings,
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
    pub fn lib(&self) -> &ElfCore<D, Arch, R, Tls> {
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
        #[cfg(feature = "object")]
        if self.core.inner.dynamic_info.is_none() {
            return Ok(Some(
                self.symbols
                    .object_symbol_addr(self.core.segments().base(), index),
            ));
        }
        let binding = SymbolCache::lookup(self.core, self.resolver, self.symbols, index);
        let (addr, effect) = binding.resolve(&**self.core)?;
        self.bindings.record(effect);
        Ok(addr)
    }

    /// Returns values supplied by the lazy binder, when active.
    #[inline]
    pub fn lazy(&self) -> Option<LazyValues> {
        self.lib().inner.runtime.lazy_values()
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
        bindings.record(effect);
        Some(addr)
    }
}

/// Event emitted after a dynamic image has been relocated.
pub struct DynamicRelocatedEvent<
    'a,
    D: Send + Sync + 'static,
    Arch: RelocationArch = NativeArch,
    R: RegionAccess = HostRegion,
    Tls: TlsResolver<Arch> = (),
> {
    core: &'a ElfCore<D, Arch, R, Tls>,
    dynamic_addr: VmAddr,
    lifecycle: LifecycleHandlers,
}

impl<'a, D: Send + Sync + 'static, Arch: RelocationArch, R: RegionAccess, Tls: TlsResolver<Arch>>
    DynamicRelocatedEvent<'a, D, Arch, R, Tls>
{
    #[inline]
    pub(crate) const fn new(
        core: &'a ElfCore<D, Arch, R, Tls>,
        dynamic_addr: VmAddr,
        lifecycle: LifecycleHandlers,
    ) -> Self {
        Self {
            core,
            dynamic_addr,
            lifecycle,
        }
    }

    /// Returns the image core associated with this event.
    #[inline]
    pub const fn core(&self) -> &ElfCore<D, Arch, R, Tls> {
        self.core
    }

    /// Returns the loader source path or caller-provided source identifier.
    #[inline]
    pub fn path(&self) -> &Path {
        self.core.path()
    }

    /// Returns the module identity used for diagnostics.
    #[inline]
    pub fn name(&self) -> &[u8] {
        self.core.name()
    }

    /// Returns the load base used by this image.
    #[inline]
    pub fn base(&self) -> VmAddr {
        self.core.segments().base()
    }

    /// Returns the runtime address of the first dynamic entry.
    #[inline]
    pub const fn dynamic_addr(&self) -> VmAddr {
        self.dynamic_addr
    }

    /// Returns mutable lifecycle setup for initialization and finalization.
    #[inline]
    pub fn lifecycle_mut(&mut self) -> &mut LifecycleHandlers {
        &mut self.lifecycle
    }

    #[inline]
    pub(crate) fn into_lifecycle(self) -> LifecycleHandlers {
        self.lifecycle
    }
}
