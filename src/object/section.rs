use core::{mem::align_of, ptr::NonNull};

use crate::{
    ByteRepr, IoError, MmapError, Result,
    elf::{ElfLayout, ElfShdr},
    memory::{ImageMemory, VmAddr},
};

pub(crate) fn section_entries<'a, L: ElfLayout, T: ByteRepr, M: ImageMemory + ?Sized>(
    memory: &'a M,
    shdr: &ElfShdr<L>,
) -> Result<&'a [T]> {
    let ptr = section_ptr(memory, shdr)?;
    // The mapping retains the initialized section for the duration of this borrow.
    Ok(unsafe { ptr.as_ref() })
}

pub(super) fn section_ptr<L: ElfLayout, T: ByteRepr, M: ImageMemory + ?Sized>(
    memory: &M,
    shdr: &ElfShdr<L>,
) -> Result<NonNull<[T]>> {
    let len = shdr.sh_size() / size_of::<T>();
    if len == 0 {
        return Ok(NonNull::slice_from_raw_parts(NonNull::dangling(), 0));
    }
    let ptr = memory
        .host_ptr_range(VmAddr::new(shdr.sh_addr()), len * size_of::<T>())
        .ok_or(MmapError::HostPointerUnavailable)?;
    if !ptr.cast::<T>().as_ptr().is_aligned() {
        return Err(IoError::ReadBufferNotAligned {
            align: align_of::<T>(),
        }
        .into());
    }
    Ok(NonNull::slice_from_raw_parts(ptr.cast(), len))
}
