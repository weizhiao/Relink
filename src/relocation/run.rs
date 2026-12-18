use crate::{
    Relocator, Result,
    arch::NativeArch,
    image::{GlobalScope, ModuleHandle, ModuleScope},
    lazy::LazyBinder,
    observer::RelocationObserver,
    relocation::{
        BindingMode, LookupOrder, Relocatable, RelocateArgs, RelocationArch, SymbolRegistry,
    },
    sync::Arc,
};

/// Per-image relocation run state.
///
/// A run owns the raw image being relocated and the scope being assembled for
/// that image. It consumes itself when [`relocate`](Self::relocate) is called.
pub struct RelocatorRun<'cfg, T, Arch: RelocationArch = NativeArch, Obs = (), Binder = ()> {
    object: T,
    observer: Obs,
    domain: crate::runtime::DomainId,
    args: RelocateArgs<'cfg, Arch, Binder>,
}

impl<Binder> Relocator<Binder> {
    /// Starts a relocation run using this reusable configuration.
    #[inline]
    pub fn run<D: Send + Sync + 'static, T, Arch>(
        &self,
        object: T,
    ) -> RelocatorRun<'_, T, Arch, (), Binder>
    where
        Arch: RelocationArch,
        T: Relocatable<D, Arch = Arch>,
    {
        RelocatorRun {
            domain: object.domain().id(),
            object,
            observer: (),
            args: RelocateArgs {
                scope: None,
                global: None,
                binding: self.binding,
                lookup_order: LookupOrder::GlobalFirst,
                symbols: None,
                run_init: self.run_init,
                lazy_binder: &self.lazy_binder,
            },
        }
    }
}

impl<'cfg, T, Arch, Obs, Binder> RelocatorRun<'cfg, T, Arch, Obs, Binder>
where
    Arch: RelocationArch,
    Binder: LazyBinder<Arch>,
{
    /// Sets the runtime-linker observer used during relocation.
    pub fn with_observer<NewObs>(
        self,
        observer: NewObs,
    ) -> RelocatorRun<'cfg, T, Arch, NewObs, Binder>
    where
        NewObs: RelocationObserver<Arch>,
    {
        RelocatorRun {
            object: self.object,
            observer,
            domain: self.domain,
            args: self.args,
        }
    }

    /// Overrides the [`Relocator`] binding policy for this image.
    /// [`BindingMode::Lazy`] requires a dynamic image and a compatible binder.
    #[inline]
    pub fn with_binding(mut self, binding: BindingMode) -> Self {
        self.args.binding = binding;
        self
    }

    /// Sets precedence between the local and context-global lookup scopes.
    #[inline]
    pub fn with_lookup_order(mut self, order: LookupOrder) -> Self {
        self.args.lookup_order = order;
        self
    }

    #[inline]
    pub(crate) fn symbol_registry(mut self, symbols: Arc<SymbolRegistry<Arch>>) -> Self {
        self.args.symbols = Some(symbols);
        self
    }

    /// Attaches a compatible [`LinkContext`](crate::LinkContext) global scope.
    ///
    /// The shared handle is retained only for the relocation run. Deferred
    /// binding stores a weak reference and therefore does not keep the context
    /// or unrelated global modules alive.
    #[inline]
    pub fn with_global_scope(mut self, global: &GlobalScope<Arch>) -> Result<Self> {
        self.domain.ensure(global.domain_id())?;
        self.args.global = Some(global.clone());
        Ok(self)
    }

    /// Replaces the local scope with these modules for eager and deferred lookup.
    /// Incompatible address domains or TLS runtimes are rejected before relocation.
    pub fn with_modules<I, R>(mut self, modules: I) -> Result<Self>
    where
        I: IntoIterator<Item = R>,
        R: Into<ModuleHandle<Arch>>,
    {
        self.args.scope = Some(ModuleScope::try_from_modules(self.domain, modules)?);
        Ok(self)
    }

    /// Uses a prebuilt local scope for eager and deferred lookup.
    pub fn with_scope(mut self, scope: ModuleScope<Arch>) -> Result<Self> {
        self.domain.ensure(scope.domain_id())?;
        self.args.scope = Some(scope);
        Ok(self)
    }
}

impl<'cfg, T, Arch, Obs, Binder> RelocatorRun<'cfg, T, Arch, Obs, Binder>
where
    Arch: RelocationArch,
    Obs: RelocationObserver<Arch>,
    Binder: LazyBinder<Arch>,
{
    /// Executes relocation with the current run state.
    pub fn relocate<D>(mut self) -> Result<<T as Relocatable<D>>::Output>
    where
        D: Send + Sync + 'static,
        T: Relocatable<D, Arch = Arch>,
    {
        self.object.relocate(self.args, &mut self.observer)
    }
}
