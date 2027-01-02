//! ELF class and byte-order layout selection.

use super::{
    ElfClass,
    raw::{
        Elf32Sym, ElfDynRaw, ElfEhdrRaw, ElfPhdrRaw, ElfRelRaw, ElfRelaRaw, ElfShdrRaw, ElfSymRaw,
        ElfWord,
    },
};
use core::fmt::{self, Display};
use elf::abi::{ELFDATA2LSB, ELFDATA2MSB, ELFDATANONE};

/// Semantic wrapper for the ELF `EI_DATA` byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct ElfDataEncoding(u8);

impl ElfDataEncoding {
    /// `ELFDATANONE`: invalid data encoding.
    pub const NONE: Self = Self(ELFDATANONE);
    /// `ELFDATA2LSB`: little-endian two's-complement data.
    pub const LSB: Self = Self(ELFDATA2LSB);
    /// `ELFDATA2MSB`: big-endian two's-complement data.
    pub const MSB: Self = Self(ELFDATA2MSB);

    /// Byte order used by native integers on the host.
    pub const NATIVE: Self = if cfg!(target_endian = "little") {
        Self::LSB
    } else {
        Self::MSB
    };

    #[inline]
    pub(crate) const fn u16(self, value: u16) -> u16 {
        if matches!(self, Self::NATIVE) {
            value
        } else {
            value.swap_bytes()
        }
    }

    #[inline]
    pub(crate) const fn u32(self, value: u32) -> u32 {
        if matches!(self, Self::NATIVE) {
            value
        } else {
            value.swap_bytes()
        }
    }

    #[inline]
    pub(crate) const fn u64(self, value: u64) -> u64 {
        if matches!(self, Self::NATIVE) {
            value
        } else {
            value.swap_bytes()
        }
    }

    #[inline]
    pub(crate) const fn read_u32(self, bytes: [u8; 4]) -> u32 {
        self.u32(u32::from_ne_bytes(bytes))
    }

    /// Creates an ELF data encoding wrapper from a raw `EI_DATA` byte.
    #[inline]
    pub const fn new(raw: u8) -> Self {
        Self(raw)
    }

    /// Returns the raw `EI_DATA` byte.
    #[inline]
    pub const fn raw(self) -> u8 {
        self.0
    }
}

impl From<u8> for ElfDataEncoding {
    #[inline]
    fn from(value: u8) -> Self {
        Self::new(value)
    }
}

impl From<ElfDataEncoding> for u8 {
    #[inline]
    fn from(value: ElfDataEncoding) -> Self {
        value.raw()
    }
}

impl Display for ElfDataEncoding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            ELFDATANONE => f.write_str("ELFDATANONE"),
            ELFDATA2LSB => f.write_str("ELFDATA2LSB"),
            ELFDATA2MSB => f.write_str("ELFDATA2MSB"),
            raw => write!(f, "unknown ELF data encoding {raw}"),
        }
    }
}

/// Selects the on-disk records and relocation bit fields for one ELF class.
///
/// Most targets can use [`Elf32Layout`] or [`Elf64Layout`] directly. To
/// customize a record, implement its [`raw`](super::raw) trait and forward
/// the remaining types to a standard layout, for example
/// `type Phdr = <Elf64Layout as ElfLayout>::Phdr;`.
///
/// Record sizes and field encodings must match the target ABI. For a different
/// byte order, supply matching records and [`ElfWord`] conversions. Relink uses
/// [`Self::DATA_ENCODING`] for fixed-width metadata such as symbol hashes.
/// [`DsoBuilder`](super::write::DsoBuilder) emits standard ELF32/ELF64 records.
pub trait ElfLayout: 'static {
    /// ELF class represented by this layout.
    const CLASS: ElfClass;
    /// ELF data encoding expected by this layout's raw field accessors.
    const DATA_ENCODING: ElfDataEncoding = ElfDataEncoding::NATIVE;
    /// Bit mask used to extract relocation type bits from `r_info`.
    const REL_MASK: usize;
    /// Bit shift used to extract relocation symbol bits from `r_info`.
    const REL_BIT: usize;

    /// Raw program-header type for this class, retained by shared runtime images.
    type Phdr: ElfPhdrRaw + Send + Sync;
    /// Raw section-header type for this class.
    type Shdr: ElfShdrRaw;
    /// Raw dynamic-entry type for this class.
    type Dyn: ElfDynRaw;
    /// Raw ELF-header type for this class.
    type Ehdr: ElfEhdrRaw;
    /// Raw explicit-addend relocation type for this class.
    type Rela: ElfRelaRaw;
    /// Raw implicit-addend relocation type for this class.
    type Rel: ElfRelRaw;
    /// Raw compact RELR relocation word for this class.
    type Relr: ElfWord;
    /// Native ELF word type for this class.
    type Word: ElfWord + Sync;
    /// Raw symbol-table entry type for this class.
    type Sym: ElfSymRaw;
}

/// Marker for 32-bit ELF class layouts.
#[derive(Debug, Clone, Copy)]
pub struct Elf32Layout;

impl ElfLayout for Elf32Layout {
    const CLASS: ElfClass = ElfClass::ELF32;
    const REL_MASK: usize = 0xFF;
    const REL_BIT: usize = 8;

    type Phdr = elf::segment::Elf32_Phdr;
    type Shdr = elf::section::Elf32_Shdr;
    type Dyn = elf::dynamic::Elf32_Dyn;
    type Ehdr = elf::file::Elf32_Ehdr;
    type Rela = elf::relocation::Elf32_Rela;
    type Rel = elf::relocation::Elf32_Rel;
    type Relr = u32;
    type Word = u32;
    type Sym = Elf32Sym;
}

/// Marker for 64-bit ELF class layouts.
#[derive(Debug, Clone, Copy)]
pub struct Elf64Layout;

impl ElfLayout for Elf64Layout {
    const CLASS: ElfClass = ElfClass::ELF64;
    const REL_MASK: usize = 0xFFFFFFFF;
    const REL_BIT: usize = 32;

    type Phdr = elf::segment::Elf64_Phdr;
    type Shdr = elf::section::Elf64_Shdr;
    type Dyn = elf::dynamic::Elf64_Dyn;
    type Ehdr = elf::file::Elf64_Ehdr;
    type Rela = elf::relocation::Elf64_Rela;
    type Rel = elf::relocation::Elf64_Rel;
    type Relr = u64;
    type Word = u64;
    type Sym = elf::symbol::Elf64_Sym;
}

#[cfg(target_pointer_width = "64")]
/// ELF layout matching the host pointer width.
pub type NativeElfLayout = Elf64Layout;
#[cfg(not(target_pointer_width = "64"))]
/// ELF layout matching the host pointer width.
pub type NativeElfLayout = Elf32Layout;
