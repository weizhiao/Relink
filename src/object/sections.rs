use super::SectionLifetime;
use crate::{
    ByteRepr, IoError, MmapError, Result,
    elf::{ElfLayout, ElfSectionId, ElfSectionType, ElfShdr, NativeElfLayout, SectionTable},
    memory::{ImageMemory, VmAddr},
};
use alloc::boxed::Box;
use core::{mem::align_of, ops::Deref, ptr::NonNull};

/// A relocatable object's [`SectionTable`] and mapping lifetimes after layout.
///
/// Dereferences to the full table, including skipped sections. Use [`Self::mapped`]
/// to check whether a section has a runtime address.
pub struct ObjectSections<L: ElfLayout = NativeElfLayout> {
    pub(super) table: SectionTable<L>,
    pub(super) lifetimes: Box<[Option<SectionLifetime>]>,
}

impl<L: ElfLayout> Deref for ObjectSections<L> {
    type Target = SectionTable<L>;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.table
    }
}

impl<L: ElfLayout> ObjectSections<L> {
    pub(super) fn has_skipped_sections(&self) -> bool {
        self.lifetimes.contains(&None)
    }

    /// Returns how long the section stays mapped, or `None` for a skipped or invalid section.
    #[inline]
    pub fn lifetime(&self, id: ElfSectionId) -> Option<SectionLifetime> {
        self.lifetimes.get(id.index()).copied().flatten()
    }

    /// Returns a section header with its runtime address in [`ElfShdr::sh_addr`].
    ///
    /// Returns `None` for skipped sections or invalid IDs.
    #[inline]
    pub fn mapped(&self, id: ElfSectionId) -> Option<&ElfShdr<L>> {
        self.lifetime(id)?;
        Some(&self.headers()[id.index()])
    }

    /// Yields `(target, relocation)` section headers in ELF order when both sections are mapped.
    pub fn relocations(&self) -> impl Iterator<Item = (&ElfShdr<L>, &ElfShdr<L>)> {
        self.iter().filter_map(|section| {
            let rel = section.header();
            if !matches!(
                rel.section_type(),
                ElfSectionType::REL | ElfSectionType::RELA
            ) {
                return None;
            }
            self.lifetime(section.id())?;
            let target = self.mapped(ElfSectionId::new(rel.sh_info() as usize))?;
            Some((target, rel))
        })
    }
}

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
        return Err(IoError::UnalignedBuffer {
            align: align_of::<T>(),
        }
        .into());
    }
    Ok(NonNull::slice_from_raw_parts(ptr.cast(), len))
}
