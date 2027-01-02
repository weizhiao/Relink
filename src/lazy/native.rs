//! Same-process native lazy binder implementation.

use super::{LazyRuntime, LazySetup, traits::LazyBinder};
use crate::{
    ByteRepr, Error, Result,
    arch::{NativeArch, dl_runtime_resolve},
    elf::ElfLayout,
    memory::VmAddr,
    relocation::RelocationArch,
};

#[cold]
#[inline(never)]
fn resolve_error(error: Error) -> ! {
    panic!("{error}");
}

unsafe fn resolve<Arch>(runtime: VmAddr, rela_idx: usize) -> usize
where
    Arch: RelocationArch,
    <Arch::Layout as ElfLayout>::Word: ByteRepr,
{
    let runtime = unsafe { LazyRuntime::<Arch>::from_runtime(runtime) };
    match runtime.resolve_default(rela_idx) {
        Ok(symbol) => symbol.get(),
        Err(error) => resolve_error(error),
    }
}

/// Native same-process lazy PLT binder for [`NativeArch`].
/// Other backends must supply a binder with a matching resolver trampoline.
#[derive(Clone, Copy, Debug, Default)]
pub struct NativeLazyBinder;

impl NativeLazyBinder {
    /// Creates a native same-process lazy binder.
    #[inline]
    pub const fn new() -> Self {
        Self
    }
}

impl<Arch> LazyBinder<Arch> for NativeLazyBinder
where
    Arch: RelocationArch,
{
    #[inline]
    fn prepare(&self, runtime: LazyRuntime<'_, Arch>) -> Result<Option<LazySetup>> {
        // dl_fixup recovers a CoreRuntime<NativeArch> from this address.
        if core::any::TypeId::of::<Arch>() != core::any::TypeId::of::<NativeArch>() {
            return Ok(None);
        }
        Ok(Some(LazySetup::new(
            runtime.runtime(),
            VmAddr::from_ptr(dl_runtime_resolve as *const ()),
        )))
    }
}

pub(crate) unsafe extern "C" fn dl_fixup(runtime: usize, rela_idx: usize) -> usize {
    unsafe { resolve::<NativeArch>(VmAddr::new(runtime), rela_idx) }
}
