use super::BindingMode;

/// Reusable relocation and lazy binding settings.
///
/// Pass a raw image to [`Self::run`], then configure its symbol scopes and observers.
/// Use [`crate::Linker`] when `DT_NEEDED` dependencies should be loaded automatically.
///
/// # Example
///
/// ```rust,no_run
/// use elf_loader::{
///     Loader, Relocator, Result,
///     AddressSpaceId, Domain,
///     image::{SyntheticModule, SyntheticSymbol},
/// };
///
/// extern "C" fn host_log(_value: i32) {}
///
/// fn main() -> Result<()> {
///     let domain = Domain::native(AddressSpaceId::PROCESS);
///     let host = SyntheticModule::new(
///         &domain,
///         "__host",
///         [SyntheticSymbol::function(c"host_log", host_log as *const ())],
///     );
///
///     let raw = Loader::new().run(domain).load_dynamic("plugin.so")?;
///     let relocator = Relocator::new();
///     let relocation = relocator.run(raw).with_modules([host])?;
///     // SAFETY: The trusted plugin imports `host_log` with the C ABI above.
///     let loaded = unsafe { relocation.relocate()? };
///
///     // SAFETY: The plugin exports `int32_t run(int32_t)`.
///     unsafe {
///         let run = loaded.require::<unsafe extern "C" fn(i32) -> i32>("run")?;
///         run(21);
///     }
///     Ok(())
/// }
/// ```
#[derive(Clone, Copy)]
pub struct Relocator<Binder = ()> {
    pub(super) lazy_binder: Binder,
    pub(super) binding: BindingMode,
}

impl Relocator<()> {
    /// Uses [`BindingMode::Default`] without a lazy binder, so binding is eager.
    #[inline]
    pub const fn new() -> Self {
        Self {
            lazy_binder: (),
            binding: BindingMode::Default,
        }
    }
}

impl Default for Relocator<()> {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl<Binder> Relocator<Binder> {
    /// Sets the binding policy inherited by relocation runs.
    ///
    /// See [`BindingMode`] for the effect of lazy jump slots on GNU RELRO.
    /// A relocation run may override this policy.
    #[inline]
    pub const fn with_binding(mut self, binding: BindingMode) -> Self {
        self.binding = binding;
        self
    }

    /// Overrides the lazy PLT binder used to prepare runtime binding.
    pub fn with_lazy_binder<NewBinder>(self, binder: NewBinder) -> Relocator<NewBinder> {
        Relocator {
            lazy_binder: binder,
            binding: self.binding,
        }
    }
}
