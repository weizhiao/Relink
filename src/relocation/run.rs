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
    /// Starts a run with an empty local scope and no global scope.
    #[inline]
    pub fn run<T: Relocatable>(&self, object: T) -> RelocatorRun<'_, T, T::Arch, (), Binder> {
        RelocatorRun {
            domain: object.domain().id(),
            object,
            observer: (),
            args: RelocateArgs {
                scope: None,
                global: None,
                binding: self.binding,
                lookup_order: LookupOrder::GlobalFirst,
                linker: None,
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

    /// Uses a global scope from the image's runtime domain.
    ///
    /// Lazy binding keeps only a weak reference to this scope. Keep global
    /// providers alive through finalization, even after their symbols bind.
    #[inline]
    pub fn with_global_scope(mut self, global: &GlobalScope<Arch>) -> Result<Self> {
        self.domain.ensure(global.domain_id())?;
        self.args.global = Some(global.clone());
        Ok(self)
    }

    /// Replaces the local lookup scope with modules from the image's runtime domain.
    pub fn with_modules<I, R>(mut self, modules: I) -> Result<Self>
    where
        I: IntoIterator<Item = R>,
        R: Into<ModuleHandle<Arch>>,
    {
        self.args.scope = Some(ModuleScope::try_from_modules(self.domain, modules)?);
        Ok(self)
    }

    /// Sets a prebuilt local lookup scope from the image's runtime domain.
    pub fn with_scope(mut self, scope: ModuleScope<Arch>) -> Result<Self> {
        self.domain.ensure(scope.domain_id())?;
        self.args.scope = Some(scope);
        Ok(self)
    }
}

impl<'cfg, T, Arch, Obs, Binder> RelocatorRun<'cfg, T, Arch, Obs, Binder>
where
    T: Relocatable<Arch = Arch>,
    Arch: RelocationArch,
    Obs: RelocationObserver<Arch>,
    Binder: LazyBinder<Arch>,
{
    pub(crate) unsafe fn relocate_for_linker(
        mut self,
        symbols: &'cfg Arc<SymbolRegistry<Arch>>,
    ) -> Result<T::Output> {
        self.args.linker = Some(symbols);
        unsafe { self.relocate() }
    }

    /// Relocates and initializes a dynamic image or object, returning
    /// a [`LoadedCore`](crate::image::LoadedCore). A [`RawElf`](crate::image::RawElf)
    /// yields a [`LoadedElf`](crate::image::LoadedElf). Static images pass through unchanged.
    ///
    /// # Errors
    /// [`BindingMode::Lazy`] rejects static images and objects. Relocation can
    /// also fail after resolvers or constructors have run.
    ///
    /// # Safety
    /// - The image must be valid for the target ABI. Each relocation target
    ///   must be exclusively writable. Implicit addends must be initialized and readable.
    /// - Code selected by the image, scopes or observers must be safe to run,
    ///   including IFUNC and IRELATIVE resolvers, constructors and finalizers.
    /// - Keep borrowed mappings and symbol providers valid through their last
    ///   use, including lazy binding and finalization. For standalone relocation
    ///   with [`crate::LinkContext`] providers, keep the context alive and retain
    ///   a lease or pin for each provider in use.
    pub unsafe fn relocate(mut self) -> Result<T::Output> {
        unsafe { self.object.relocate(self.args, &mut self.observer) }
    }
}
