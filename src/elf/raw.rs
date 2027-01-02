//! Record accessors for custom [`super::ElfLayout`] implementations.
//!
//! Reuse standard records through associated types such as
//! `<Elf64Layout as ElfLayout>::Phdr`. Implement only the traits for records
//! that differ. Each record must satisfy [`ByteRepr`]. Accessors convert
//! between the file representation and host integers.

use crate::ByteRepr;

/// Integer representation used for ELF addresses, offsets, and sizes.
///
/// ELF32 layouts use `u32`, while ELF64 layouts use `u64`. The conversions
/// provide one layout-independent boundary for the higher-level ELF readers.
pub trait ElfWord: Copy + ByteRepr + 'static {
    /// Width of this ELF word in bits.
    const BITS: usize;

    /// Converts a host-sized value into an ELF word.
    fn from_usize(value: usize) -> Self;
    /// Converts an ELF word into a host-sized value.
    fn to_usize(self) -> usize;
    /// Converts an ELF word into `u64` without losing an ELF32 value.
    fn to_u64(self) -> u64;
}

impl ElfWord for u32 {
    const BITS: usize = u32::BITS as usize;

    #[inline]
    fn from_usize(value: usize) -> Self {
        value as Self
    }

    #[inline]
    fn to_usize(self) -> usize {
        self as usize
    }

    #[inline]
    fn to_u64(self) -> u64 {
        u64::from(self)
    }
}

impl ElfWord for u64 {
    const BITS: usize = u64::BITS as usize;

    #[inline]
    fn from_usize(value: usize) -> Self {
        value as Self
    }

    #[inline]
    fn to_usize(self) -> usize {
        self as usize
    }

    #[inline]
    fn to_u64(self) -> u64 {
        self
    }
}

/// Field access for an ELF file header.
pub trait ElfEhdrRaw: ByteRepr + 'static {
    /// Returns `e_ident`.
    fn e_ident(&self) -> &[u8; elf::abi::EI_NIDENT];
    /// Returns `e_type`.
    fn e_type(&self) -> u16;
    /// Returns `e_machine`.
    fn e_machine(&self) -> u16;
    /// Returns `e_flags`.
    fn e_flags(&self) -> u32;
    /// Returns `e_entry`.
    fn e_entry(&self) -> usize;
    /// Returns `e_phoff`.
    fn e_phoff(&self) -> usize;
    /// Returns `e_shoff`.
    fn e_shoff(&self) -> usize;
    /// Returns `e_phentsize`.
    fn e_phentsize(&self) -> usize;
    /// Returns `e_phnum`.
    fn e_phnum(&self) -> usize;
    /// Returns `e_shentsize`.
    fn e_shentsize(&self) -> usize;
    /// Returns `e_shnum`.
    fn e_shnum(&self) -> usize;
    /// Returns `e_shstrndx`.
    fn e_shstrndx(&self) -> usize;
}

macro_rules! impl_ehdr_raw {
    ($ty:ty) => {
        // The ELF32 and ELF64 header layouts contain only integers and bytes, with no padding.
        unsafe impl ByteRepr for $ty {}

        impl ElfEhdrRaw for $ty {
            #[inline]
            fn e_ident(&self) -> &[u8; elf::abi::EI_NIDENT] {
                &self.e_ident
            }

            #[inline]
            fn e_type(&self) -> u16 {
                self.e_type
            }

            #[inline]
            fn e_machine(&self) -> u16 {
                self.e_machine
            }

            #[inline]
            fn e_flags(&self) -> u32 {
                self.e_flags
            }

            #[inline]
            fn e_entry(&self) -> usize {
                self.e_entry as usize
            }

            #[inline]
            fn e_phoff(&self) -> usize {
                self.e_phoff as usize
            }

            #[inline]
            fn e_shoff(&self) -> usize {
                self.e_shoff as usize
            }

            #[inline]
            fn e_phentsize(&self) -> usize {
                self.e_phentsize as usize
            }

            #[inline]
            fn e_phnum(&self) -> usize {
                self.e_phnum as usize
            }

            #[inline]
            fn e_shentsize(&self) -> usize {
                self.e_shentsize as usize
            }

            #[inline]
            fn e_shnum(&self) -> usize {
                self.e_shnum as usize
            }

            #[inline]
            fn e_shstrndx(&self) -> usize {
                self.e_shstrndx as usize
            }
        }
    };
}

impl_ehdr_raw!(elf::file::Elf32_Ehdr);
impl_ehdr_raw!(elf::file::Elf64_Ehdr);

/// Field access for a program header.
pub trait ElfPhdrRaw: ByteRepr + 'static {
    /// Sets `p_type`.
    fn set_p_type(&mut self, value: u32);
    /// Sets `p_flags`.
    fn set_p_flags(&mut self, value: u32);
    /// Sets `p_offset`.
    fn set_p_offset(&mut self, value: usize);
    /// Sets `p_vaddr`.
    fn set_p_vaddr(&mut self, value: usize);
    /// Sets `p_paddr`.
    fn set_p_paddr(&mut self, value: usize);
    /// Sets `p_filesz`.
    fn set_p_filesz(&mut self, value: usize);
    /// Sets `p_memsz`.
    fn set_p_memsz(&mut self, value: usize);
    /// Sets `p_align`.
    fn set_p_align(&mut self, value: usize);

    /// Returns `p_type`.
    fn p_type(&self) -> u32;
    /// Returns `p_flags`.
    fn p_flags(&self) -> u32;
    /// Returns `p_offset`.
    fn p_offset(&self) -> usize;
    /// Returns `p_vaddr`.
    fn p_vaddr(&self) -> usize;
    /// Returns `p_paddr`.
    fn p_paddr(&self) -> usize;
    /// Returns `p_filesz`.
    fn p_filesz(&self) -> usize;
    /// Returns `p_memsz`.
    fn p_memsz(&self) -> usize;
    /// Returns `p_align`.
    fn p_align(&self) -> usize;
}

macro_rules! impl_phdr_raw {
    ($ty:ty) => {
        // SAFETY: the standard record consists of integer fields without padding.
        unsafe impl ByteRepr for $ty {}

        impl ElfPhdrRaw for $ty {
            #[inline]
            fn set_p_type(&mut self, value: u32) {
                self.p_type = value;
            }

            #[inline]
            fn set_p_flags(&mut self, value: u32) {
                self.p_flags = value;
            }

            #[inline]
            fn set_p_offset(&mut self, value: usize) {
                self.p_offset = value as _;
            }

            #[inline]
            fn set_p_vaddr(&mut self, value: usize) {
                self.p_vaddr = value as _;
            }

            #[inline]
            fn set_p_paddr(&mut self, value: usize) {
                self.p_paddr = value as _;
            }

            #[inline]
            fn set_p_filesz(&mut self, value: usize) {
                self.p_filesz = value as _;
            }

            #[inline]
            fn set_p_memsz(&mut self, value: usize) {
                self.p_memsz = value as _;
            }

            #[inline]
            fn set_p_align(&mut self, value: usize) {
                self.p_align = value as _;
            }

            #[inline]
            fn p_type(&self) -> u32 {
                self.p_type
            }

            #[inline]
            fn p_flags(&self) -> u32 {
                self.p_flags
            }

            #[inline]
            fn p_offset(&self) -> usize {
                self.p_offset as usize
            }

            #[inline]
            fn p_vaddr(&self) -> usize {
                self.p_vaddr as usize
            }

            #[inline]
            fn p_paddr(&self) -> usize {
                self.p_paddr as usize
            }

            #[inline]
            fn p_filesz(&self) -> usize {
                self.p_filesz as usize
            }

            #[inline]
            fn p_memsz(&self) -> usize {
                self.p_memsz as usize
            }

            #[inline]
            fn p_align(&self) -> usize {
                self.p_align as usize
            }
        }
    };
}

impl_phdr_raw!(elf::segment::Elf32_Phdr);
impl_phdr_raw!(elf::segment::Elf64_Phdr);

/// Field access for a section header.
pub trait ElfShdrRaw: ByteRepr + 'static {
    /// Sets `sh_name`.
    fn set_sh_name(&mut self, value: u32);
    /// Sets `sh_type`.
    fn set_sh_type(&mut self, value: u32);
    /// Sets `sh_flags`.
    fn set_sh_flags(&mut self, value: u64);
    /// Sets `sh_addr`.
    fn set_sh_addr(&mut self, value: usize);
    /// Adds a byte offset to `sh_addr`.
    fn add_sh_addr(&mut self, value: usize);
    /// Sets `sh_offset`.
    fn set_sh_offset(&mut self, value: usize);
    /// Sets `sh_size`.
    fn set_sh_size(&mut self, value: usize);
    /// Sets `sh_link`.
    fn set_sh_link(&mut self, value: u32);
    /// Sets `sh_info`.
    fn set_sh_info(&mut self, value: u32);
    /// Sets `sh_addralign`.
    fn set_sh_addralign(&mut self, value: usize);
    /// Sets `sh_entsize`.
    fn set_sh_entsize(&mut self, value: usize);

    /// Returns `sh_name`.
    fn sh_name(&self) -> u32;
    /// Returns `sh_type`.
    fn sh_type(&self) -> u32;
    /// Returns `sh_flags`.
    fn sh_flags(&self) -> u64;
    /// Returns `sh_addr`.
    fn sh_addr(&self) -> usize;
    /// Returns `sh_offset`.
    fn sh_offset(&self) -> usize;
    /// Returns `sh_size`.
    fn sh_size(&self) -> usize;
    /// Returns `sh_link`.
    fn sh_link(&self) -> u32;
    /// Returns `sh_info`.
    fn sh_info(&self) -> u32;
    /// Returns `sh_addralign`.
    fn sh_addralign(&self) -> usize;
    /// Returns `sh_entsize`.
    fn sh_entsize(&self) -> usize;
}

macro_rules! impl_shdr_raw {
    ($ty:ty) => {
        // SAFETY: the standard record consists of integer fields without padding.
        unsafe impl ByteRepr for $ty {}

        impl ElfShdrRaw for $ty {
            #[inline]
            fn set_sh_name(&mut self, value: u32) {
                self.sh_name = value;
            }

            #[inline]
            fn set_sh_type(&mut self, value: u32) {
                self.sh_type = value;
            }

            #[inline]
            fn set_sh_flags(&mut self, value: u64) {
                self.sh_flags = value as _;
            }

            #[inline]
            fn set_sh_addr(&mut self, value: usize) {
                self.sh_addr = value as _;
            }

            #[inline]
            fn add_sh_addr(&mut self, value: usize) {
                self.sh_addr = self.sh_addr.wrapping_add(value as _);
            }

            #[inline]
            fn set_sh_offset(&mut self, value: usize) {
                self.sh_offset = value as _;
            }

            #[inline]
            fn set_sh_size(&mut self, value: usize) {
                self.sh_size = value as _;
            }

            #[inline]
            fn set_sh_link(&mut self, value: u32) {
                self.sh_link = value;
            }

            #[inline]
            fn set_sh_info(&mut self, value: u32) {
                self.sh_info = value;
            }

            #[inline]
            fn set_sh_addralign(&mut self, value: usize) {
                self.sh_addralign = value as _;
            }

            #[inline]
            fn set_sh_entsize(&mut self, value: usize) {
                self.sh_entsize = value as _;
            }

            #[inline]
            fn sh_name(&self) -> u32 {
                self.sh_name
            }

            #[inline]
            fn sh_type(&self) -> u32 {
                self.sh_type
            }

            #[inline]
            fn sh_flags(&self) -> u64 {
                u64::from(self.sh_flags)
            }

            #[inline]
            fn sh_addr(&self) -> usize {
                self.sh_addr as usize
            }

            #[inline]
            fn sh_offset(&self) -> usize {
                self.sh_offset as usize
            }

            #[inline]
            fn sh_size(&self) -> usize {
                self.sh_size as usize
            }

            #[inline]
            fn sh_link(&self) -> u32 {
                self.sh_link
            }

            #[inline]
            fn sh_info(&self) -> u32 {
                self.sh_info
            }

            #[inline]
            fn sh_addralign(&self) -> usize {
                self.sh_addralign as usize
            }

            #[inline]
            fn sh_entsize(&self) -> usize {
                self.sh_entsize as usize
            }
        }
    };
}

impl_shdr_raw!(elf::section::Elf32_Shdr);
impl_shdr_raw!(elf::section::Elf64_Shdr);

/// Field access for a dynamic table entry.
pub trait ElfDynRaw: ByteRepr + 'static {
    /// Sets `d_tag`.
    fn set_d_tag(&mut self, value: i64);
    /// Sets `d_un`.
    fn set_d_un(&mut self, value: usize);
    /// Returns `d_tag`.
    fn d_tag(&self) -> i64;
    /// Returns `d_un`.
    fn d_un(&self) -> usize;
}

macro_rules! impl_dyn_raw {
    ($ty:ty) => {
        // SAFETY: the standard record consists of integer fields without padding.
        unsafe impl ByteRepr for $ty {}

        impl ElfDynRaw for $ty {
            #[inline]
            fn set_d_tag(&mut self, value: i64) {
                self.d_tag = value as _;
            }

            #[inline]
            fn set_d_un(&mut self, value: usize) {
                self.d_un = value as _;
            }

            #[inline]
            fn d_tag(&self) -> i64 {
                i64::from(self.d_tag)
            }

            #[inline]
            fn d_un(&self) -> usize {
                self.d_un as usize
            }
        }
    };
}

impl_dyn_raw!(elf::dynamic::Elf32_Dyn);
impl_dyn_raw!(elf::dynamic::Elf64_Dyn);

/// Field access for a relocation entry.
pub trait ElfRelRaw: ByteRepr + 'static {
    /// Returns `r_offset`.
    fn r_offset(&self) -> usize;
    /// Returns `r_info`.
    fn r_info(&self) -> usize;

    /// Builds an entry from raw `r_offset`/`r_info` fields.
    fn from_fields(r_offset: usize, r_info: usize) -> Self;
}

macro_rules! impl_rel_raw {
    ($ty:ty) => {
        // SAFETY: the standard record consists of integer fields without padding.
        unsafe impl ByteRepr for $ty {}

        impl ElfRelRaw for $ty {
            #[inline]
            fn r_offset(&self) -> usize {
                self.r_offset as usize
            }

            #[inline]
            fn r_info(&self) -> usize {
                self.r_info as usize
            }

            #[inline]
            fn from_fields(r_offset: usize, r_info: usize) -> Self {
                Self {
                    r_offset: r_offset as _,
                    r_info: r_info as _,
                }
            }
        }
    };
}

impl_rel_raw!(elf::relocation::Elf32_Rel);
impl_rel_raw!(elf::relocation::Elf64_Rel);

/// Field access for a relocation entry with an explicit addend.
pub trait ElfRelaRaw: ElfRelRaw {
    /// Returns `r_addend`.
    fn r_addend(&self) -> isize;

    /// Builds an entry from its raw `r_offset`/`r_info`/`r_addend` fields, used
    /// when expanding Android packed relocations into plain entries.
    fn from_fields(r_offset: usize, r_info: usize, r_addend: isize) -> Self;
}

macro_rules! impl_rela_raw {
    ($ty:ty) => {
        // SAFETY: the standard record consists of integer fields without padding.
        unsafe impl ByteRepr for $ty {}

        impl ElfRelRaw for $ty {
            #[inline]
            fn r_offset(&self) -> usize {
                self.r_offset as usize
            }

            #[inline]
            fn r_info(&self) -> usize {
                self.r_info as usize
            }

            #[inline]
            fn from_fields(r_offset: usize, r_info: usize) -> Self {
                Self {
                    r_offset: r_offset as _,
                    r_info: r_info as _,
                    r_addend: 0,
                }
            }
        }

        impl ElfRelaRaw for $ty {
            #[inline]
            fn r_addend(&self) -> isize {
                self.r_addend as isize
            }

            #[inline]
            fn from_fields(r_offset: usize, r_info: usize, r_addend: isize) -> Self {
                Self {
                    r_offset: r_offset as _,
                    r_info: r_info as _,
                    r_addend: r_addend as _,
                }
            }
        }
    };
}

impl_rela_raw!(elf::relocation::Elf32_Rela);
impl_rela_raw!(elf::relocation::Elf64_Rela);

/// Field access for a symbol table entry.
pub trait ElfSymRaw: ByteRepr + Send + Sync + 'static {
    /// Creates a symbol from the supplied field values.
    fn from_fields(
        st_name: usize,
        st_value: usize,
        st_size: usize,
        st_info: u8,
        st_other: u8,
        st_shndx: u16,
    ) -> Self;
    /// Returns `st_name`.
    fn st_name(&self) -> usize;
    /// Returns `st_value`.
    fn st_value(&self) -> usize;
    /// Sets `st_value`.
    fn set_st_value(&mut self, value: usize);
    /// Returns `st_size`.
    fn st_size(&self) -> usize;
    /// Returns `st_info`.
    fn st_info(&self) -> u8;
    /// Returns `st_other`.
    fn st_other(&self) -> u8;
    /// Returns `st_shndx`.
    fn st_shndx(&self) -> u16;
}

macro_rules! impl_sym_raw {
    ($ty:ty) => {
        // SAFETY: the standard record consists of integer fields without padding.
        unsafe impl ByteRepr for $ty {}

        impl ElfSymRaw for $ty {
            #[inline]
            fn from_fields(
                st_name: usize,
                st_value: usize,
                st_size: usize,
                st_info: u8,
                st_other: u8,
                st_shndx: u16,
            ) -> Self {
                Self {
                    st_name: st_name as _,
                    st_value: st_value as _,
                    st_size: st_size as _,
                    st_info,
                    st_other,
                    st_shndx: st_shndx as _,
                }
            }

            #[inline]
            fn st_name(&self) -> usize {
                self.st_name as usize
            }

            #[inline]
            fn st_value(&self) -> usize {
                self.st_value as usize
            }

            #[inline]
            fn set_st_value(&mut self, value: usize) {
                self.st_value = value as _;
            }

            #[inline]
            fn st_size(&self) -> usize {
                self.st_size as usize
            }

            #[inline]
            fn st_info(&self) -> u8 {
                self.st_info
            }

            #[inline]
            fn st_other(&self) -> u8 {
                self.st_other
            }

            #[inline]
            fn st_shndx(&self) -> u16 {
                self.st_shndx as u16
            }
        }
    };
}

/// Native-endian ELF32 symbol table entry.
#[repr(C)]
pub struct Elf32Sym {
    /// Offset into the symbol string table.
    pub st_name: u32,
    /// Symbol value.
    pub st_value: u32,
    /// Symbol size in bytes.
    pub st_size: u32,
    /// Packed symbol binding and type.
    pub st_info: u8,
    /// Symbol visibility and target-specific flags.
    pub st_other: u8,
    /// Section index associated with this symbol.
    pub st_shndx: u16,
}

impl_sym_raw!(Elf32Sym);
impl_sym_raw!(elf::symbol::Elf64_Sym);
