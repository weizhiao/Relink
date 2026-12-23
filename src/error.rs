//! Error types returned by Relink APIs.

use crate::{
    elf::{ElfClass, ElfDataEncoding, ElfDynamicTag, ElfFileType, ElfMachine},
    image::ModuleInstanceId,
    input::ModuleSourceId,
    linker::{ContextId, ModuleId},
    runtime::DomainId,
    tls::TlsModuleId,
};
use alloc::{borrow::Cow, boxed::Box};
use core::fmt::{self, Display};

/// Structured I/O error details.
#[derive(Debug)]
pub enum IoError {
    /// File-backed input is unavailable on the selected platform.
    FileAccessUnsupported,
    /// The provided path contains an interior NUL byte.
    NullByteInPath,
    /// `open failed for {path} with error: {code}`
    Open {
        /// Path that failed to open.
        path: Box<[u8]>,
        /// Platform error code returned by the open operation.
        code: u32,
    },
    /// `file information query failed with error: {code}`
    FileInfo {
        /// Platform error code returned by the metadata query.
        code: u32,
    },
    /// `seek failed with error: {code}`
    Seek {
        /// Platform error code returned by the seek operation.
        code: u32,
    },
    /// `read failed with error: {code}`
    Read {
        /// Platform error code returned by the read operation.
        code: u32,
    },
    /// Input ended before the requested buffer was filled.
    UnexpectedEof,
    /// `read buffer is too large`
    BufferTooLarge,
    /// `out of memory while allocating read buffer`
    OutOfMemory,
    /// `read offset out of bounds: offset {offset}, len {len}, available {available}`
    ReadOutOfBounds(Box<ReadBoundsError>),
    /// The temporary read buffer is not aligned for the requested view.
    UnalignedBuffer {
        /// Required byte alignment.
        align: usize,
    },
    /// The system could not close the file.
    Close {
        /// Platform error code returned by the close operation.
        code: u32,
    },
}

/// Structured details for an out-of-bounds read.
#[derive(Debug)]
#[non_exhaustive]
pub struct ReadBoundsError {
    /// Requested byte offset from the start of the input.
    pub offset: usize,
    /// Number of bytes requested.
    pub len: usize,
    /// Total input length in bytes.
    pub available: usize,
}

impl ReadBoundsError {
    #[inline]
    pub(crate) fn new(offset: usize, len: usize, available: usize) -> Self {
        Self {
            offset,
            len,
            available,
        }
    }
}

impl Display for ReadBoundsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "read offset out of bounds: offset {}, len {}, available {}",
            self.offset, self.len, self.available
        )
    }
}

impl Display for IoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FileAccessUnsupported => {
                f.write_str("file access is unsupported on this platform")
            }
            Self::NullByteInPath => f.write_str("path contains an interior NUL byte"),
            Self::Open { path, code } => {
                write!(
                    f,
                    "open failed for {} with error: {code}",
                    path.escape_ascii()
                )
            }
            Self::FileInfo { code } => {
                write!(f, "file information query failed with error: {code}")
            }
            Self::Seek { code } => write!(f, "seek failed with error: {code}"),
            Self::Read { code } => write!(f, "read failed with error: {code}"),
            Self::UnexpectedEof => f.write_str("unexpected end of file"),
            Self::BufferTooLarge => f.write_str("read buffer is too large"),
            Self::OutOfMemory => f.write_str("out of memory while allocating read buffer"),
            Self::ReadOutOfBounds(err) => Display::fmt(err, f),
            Self::UnalignedBuffer { align } => {
                write!(f, "read buffer is not aligned to {align} bytes")
            }
            Self::Close { code } => write!(f, "close failed with error: {code}"),
        }
    }
}

/// Structured memory-mapping error details.
#[derive(Debug)]
pub enum MmapError {
    /// This backend does not support the requested file-mapping operation.
    FileMappingUnsupported,
    #[cfg(not(windows))]
    /// `mmap failed with error: {code}`
    Mmap {
        /// Platform error code returned by `mmap`.
        code: u32,
    },
    #[cfg(not(windows))]
    /// `mmap anonymous failed with error: {code}`
    MmapAnonymous {
        /// Platform error code returned by anonymous `mmap`.
        code: u32,
    },
    #[cfg(not(windows))]
    /// `munmap failed with error: {code}`
    Munmap {
        /// Platform error code returned by `munmap`.
        code: u32,
    },
    #[cfg(windows)]
    /// `MapViewOfFile3 failed with error: {code}`
    MapViewOfFile3 {
        /// Windows error code returned by `MapViewOfFile3`.
        code: u32,
    },
    #[cfg(windows)]
    /// `VirtualAlloc failed with error: {code}`
    VirtualAlloc {
        /// Windows error code returned by `VirtualAlloc`.
        code: u32,
    },
    #[cfg(windows)]
    /// A call to `VirtualAlloc2` failed.
    VirtualAlloc2 {
        /// Windows error code returned by `VirtualAlloc2`.
        code: u32,
    },
    #[cfg(windows)]
    /// A call to `VirtualProtect` failed.
    VirtualProtect {
        /// Windows error code returned by `VirtualProtect`.
        code: u32,
    },
    #[cfg(not(windows))]
    /// `mprotect failed with error: {code}`
    Mprotect {
        /// Platform error code returned by memory protection changes.
        code: u32,
    },
    /// `madvise failed with error: {code}`
    Madvise {
        /// Platform error code returned by `madvise`.
        code: u32,
    },
    /// The module has no backing image to read or write.
    NoImage,
    /// A mapped-region byte range is outside the region bounds.
    InvalidRange,
    /// The mapped bytes cannot form a slice of the requested element type.
    InvalidViewLayout,
    /// The mapped region cannot expose a host-accessible pointer.
    HostPointerUnavailable,
    #[cfg(windows)]
    /// `CreateFileMappingW failed with error: {code}`
    CreateFileMappingW {
        /// Windows error code returned by `CreateFileMappingW`.
        code: u32,
    },
    #[cfg(windows)]
    /// `VirtualFree failed with error: {code}`
    VirtualFree {
        /// Windows error code returned by `VirtualFree`.
        code: u32,
    },
    #[cfg(windows)]
    /// Failed to query the process's virtual memory layout.
    VirtualQuery {
        /// Windows error code returned by `VirtualQuery`.
        code: u32,
    },
    #[cfg(windows)]
    /// Failed to unmap a file view.
    UnmapViewOfFile {
        /// Windows error code returned by `UnmapViewOfFile`.
        code: u32,
    },
}

impl Display for MmapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FileMappingUnsupported => {
                f.write_str("the requested file-mapping operation is unsupported by this backend")
            }
            #[cfg(not(windows))]
            Self::Mmap { code } => write!(f, "mmap failed with error: {code}"),
            #[cfg(not(windows))]
            Self::MmapAnonymous { code } => {
                write!(f, "mmap anonymous failed with error: {code}")
            }
            #[cfg(not(windows))]
            Self::Munmap { code } => write!(f, "munmap failed with error: {code}"),
            #[cfg(windows)]
            Self::MapViewOfFile3 { code } => {
                write!(f, "MapViewOfFile3 failed with error: {code}")
            }
            #[cfg(windows)]
            Self::VirtualAlloc { code } => {
                write!(f, "VirtualAlloc failed with error: {code}")
            }
            #[cfg(windows)]
            Self::VirtualAlloc2 { code } => write!(f, "VirtualAlloc2 failed with error: {code}"),
            #[cfg(windows)]
            Self::VirtualProtect { code } => write!(f, "VirtualProtect failed with error: {code}"),
            #[cfg(not(windows))]
            Self::Mprotect { code } => write!(f, "mprotect failed with error: {code}"),
            Self::Madvise { code } => write!(f, "madvise failed with error: {code}"),
            Self::NoImage => f.write_str("module has no backing image"),
            Self::InvalidRange => f.write_str("mapped region range is out of bounds"),
            Self::InvalidViewLayout => {
                f.write_str("mapped bytes have an invalid size or alignment for the requested type")
            }
            Self::HostPointerUnavailable => f.write_str("mapped region is not host-accessible"),
            #[cfg(windows)]
            Self::CreateFileMappingW { code } => {
                write!(f, "CreateFileMappingW failed with error: {code}")
            }
            #[cfg(windows)]
            Self::VirtualFree { code } => {
                write!(f, "VirtualFree failed with error: {code}")
            }
            #[cfg(windows)]
            Self::VirtualQuery { code } => {
                write!(f, "VirtualQuery failed with error: {code}")
            }
            #[cfg(windows)]
            Self::UnmapViewOfFile { code } => {
                write!(f, "UnmapViewOfFile failed with error: {code}")
            }
        }
    }
}

/// Structured relocation-table parsing error details.
#[derive(Debug)]
pub enum RelocTableError {
    /// A dynamic relocation table uses a format incompatible with the target.
    FormatMismatch {
        /// Tag declaring the format.
        tag: ElfDynamicTag,
        /// Format required by the target.
        expected: ElfDynamicTag,
        /// Format declared by the image.
        actual: ElfDynamicTag,
    },
    /// A relocation count exceeds the available portion of the dynamic table.
    CountOutOfRange {
        /// Dynamic tag identifying the count or relocation table.
        tag: ElfDynamicTag,
        /// Requested number of relocation entries.
        count: usize,
        /// Number of entries available in that portion of the table.
        available: usize,
    },

    /// The packed relocation stream does not start with the `APS2` signature.
    InvalidPackedHeader,
    /// The packed relocation stream ends before a field is complete.
    PackedTruncated,
    /// A packed relocation field exceeds the supported LEB128 width.
    PackedLeb128Overflow,
    /// A packed relocation group exceeds the declared relocation count.
    PackedGroupCountOverflow,
    /// The declared entry size does not match the selected ELF layout.
    InvalidEntrySize {
        /// Dynamic tag declaring the entry size.
        tag: ElfDynamicTag,
        /// Entry size required by the selected ELF layout.
        expected: usize,
        /// Entry size declared by the dynamic section.
        actual: usize,
    },
}

impl Display for RelocTableError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FormatMismatch {
                tag,
                expected,
                actual,
            } => {
                if tag != actual {
                    write!(f, "{tag}: ")?;
                }
                write!(f, "expected {expected} relocations, found {actual}")
            }
            Self::CountOutOfRange {
                tag,
                count,
                available,
            } => {
                let table = if *tag == ElfDynamicTag::JMPREL {
                    "remaining dynamic relocation length"
                } else {
                    "dynamic relocation table length"
                };
                write!(
                    f,
                    "{tag} relocation count {count} exceeds {table} {available}"
                )
            }
            Self::InvalidPackedHeader => {
                f.write_str("invalid packed relocation header: expected APS2")
            }
            Self::PackedTruncated => f.write_str("packed relocation truncated"),
            Self::PackedLeb128Overflow => f.write_str("packed relocation LEB128 overflow"),
            Self::PackedGroupCountOverflow => {
                f.write_str("packed relocation group overflows declared count")
            }
            Self::InvalidEntrySize {
                tag,
                expected,
                actual,
            } => write!(
                f,
                "{tag} relocation entry size {actual} does not match expected size {expected}"
            ),
        }
    }
}

/// Malformed dynamic-table details stored separately to keep [`Error`] compact.
#[derive(Debug)]
pub struct MalformedTableError {
    /// Dynamic tag identifying the table that failed validation.
    pub tag: ElfDynamicTag,
    /// Reason the table is malformed, without repeating the dynamic tag.
    pub detail: &'static str,
}

/// Structured dynamic-section parsing error details.
#[derive(Debug)]
pub enum DynamicError {
    /// `{tag}` is required by the ABI but missing from the dynamic section.
    MissingTag {
        /// Required dynamic tag.
        tag: ElfDynamicTag,
    },
    /// A dynamic-section address calculation overflowed.
    AddressOverflow,
    /// The dynamic table byte size is not a multiple of an `ElfDyn` entry.
    InvalidTableSize {
        /// Byte size declared by `PT_DYNAMIC.p_filesz`.
        size: usize,
        /// Size of one dynamic-table entry for the selected ELF layout.
        entry_size: usize,
    },
    /// A relocation table described by the dynamic section is invalid.
    InvalidRelocTable(Box<RelocTableError>),
    /// Neither `DT_HASH` nor `DT_GNU_HASH` is present.
    MissingHashTable,
    /// A required dynamic hash subtable is empty.
    EmptyHashTable {
        /// Name of the empty hash subtable.
        table: &'static str,
    },
    /// A GNU hash bucket names a symbol index before the GNU hash symbol bias.
    InvalidGnuHashBucket {
        /// Symbol index read from the GNU hash bucket table.
        bucket_symbol: usize,
        /// GNU hash symbol bias declared by the hash header.
        symbol_bias: usize,
    },
    /// A table described by the dynamic section is malformed.
    MalformedTable(Box<MalformedTableError>),
}

impl DynamicError {
    #[inline]
    pub(crate) fn malformed_table(tag: ElfDynamicTag, detail: &'static str) -> Self {
        Self::MalformedTable(Box::new(MalformedTableError { tag, detail }))
    }
}

impl Display for MalformedTableError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.tag, self.detail)
    }
}

impl Display for DynamicError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingTag { tag } => {
                write!(f, "dynamic section is missing required tag {tag}")
            }
            Self::AddressOverflow => f.write_str("dynamic section address calculation overflowed"),
            Self::InvalidTableSize { size, entry_size } => write!(
                f,
                "dynamic table size {size} is not a multiple of entry size {entry_size}"
            ),
            Self::InvalidRelocTable(reason) => Display::fmt(reason, f),
            Self::MissingHashTable => {
                f.write_str("dynamic section requires DT_HASH or DT_GNU_HASH")
            }
            Self::EmptyHashTable { table } => write!(f, "{table} is empty"),
            Self::InvalidGnuHashBucket {
                bucket_symbol,
                symbol_bias,
            } => write!(
                f,
                "DT_GNU_HASH bucket symbol index {bucket_symbol} precedes symbol bias {symbol_bias}"
            ),
            Self::MalformedTable(error) => Display::fmt(error, f),
        }
    }
}

/// Structured ELF note parsing error details.
#[derive(Debug)]
pub enum NoteError {
    /// The note alignment is not supported.
    InvalidAlign {
        /// Alignment value supplied by the note section or segment.
        align: usize,
    },
    /// The note header is truncated.
    Header {
        /// Byte offset of the note header.
        offset: usize,
        /// Remaining bytes from `offset`.
        remaining: usize,
    },
    /// The note name field is truncated.
    Name {
        /// Byte offset of the note header.
        offset: usize,
        /// Size declared by `n_namesz`.
        size: usize,
        /// Bytes remaining at the name field.
        remaining: usize,
    },
    /// The note descriptor field is truncated.
    Desc {
        /// Byte offset of the note header.
        offset: usize,
        /// Size declared by `n_descsz`.
        size: usize,
        /// Bytes remaining at the descriptor field.
        remaining: usize,
    },
    /// A note field offset calculation overflowed.
    Overflow {
        /// Byte offset of the note header.
        offset: usize,
    },
}

impl Display for NoteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidAlign { align } => write!(f, "invalid ELF note alignment {align}"),
            Self::Header { offset, remaining } => write!(
                f,
                "ELF note header at offset {offset} is truncated: {remaining} bytes remaining"
            ),
            Self::Name {
                offset,
                size,
                remaining,
            } => write!(
                f,
                "ELF note at offset {offset} has invalid name size {size}: {remaining} bytes remaining"
            ),
            Self::Desc {
                offset,
                size,
                remaining,
            } => write!(
                f,
                "ELF note at offset {offset} has invalid descriptor size {size}: {remaining} bytes remaining"
            ),
            Self::Overflow { offset } => {
                write!(
                    f,
                    "ELF note at offset {offset} overflows address calculation"
                )
            }
        }
    }
}

/// Structured ELF header parsing error details.
#[derive(Debug)]
pub enum EhdrError {
    /// The ELF magic bytes do not match `0x7fELF`.
    InvalidMagic,
    /// `invalid ELF class: {found}`
    InvalidClass {
        /// ELF class found in the file header.
        found: ElfClass,
    },
    /// `invalid ELF data encoding: {found}`
    InvalidDataEncoding {
        /// ELF data encoding found in the file header.
        found: ElfDataEncoding,
    },
    /// `file class mismatch: expected {expected}, found {found}`
    ClassMismatch {
        /// ELF class expected by the selected loader configuration.
        expected: ElfClass,
        /// ELF class found in the file header.
        found: ElfClass,
    },
    /// `file endian mismatch: expected {expected}, found {found}`
    EndianMismatch {
        /// ELF data encoding expected by this build.
        expected: ElfDataEncoding,
        /// ELF data encoding found in the file header.
        found: ElfDataEncoding,
    },
    /// The ELF version is not `EV_CURRENT`.
    InvalidVersion,
    /// `file arch mismatch: expected {expected}, found {found}`
    ArchMismatch {
        /// Machine type expected by the selected target architecture.
        expected: ElfMachine,
        /// Machine type found in the file header.
        found: ElfMachine,
    },
    /// The target-specific ELF header flags are unsupported.
    InvalidFlags {
        /// Machine type whose `e_flags` were rejected.
        machine: ElfMachine,
        /// Raw `e_flags` value from the ELF header.
        flags: u32,
        /// Static detail describing why the flags are unsupported.
        detail: &'static str,
    },
    /// The file type is not accepted by the requested loading operation.
    UnexpectedFileType {
        /// File types accepted by the operation.
        expected: &'static [ElfFileType],
        /// File type found in the ELF header.
        found: ElfFileType,
    },
    /// Relocatable object support is disabled for this build.
    ObjectDisabled,
}

impl Display for EhdrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic => f.write_str("invalid ELF magic"),
            Self::InvalidClass { found } => write!(f, "invalid ELF class: {found}"),
            Self::InvalidDataEncoding { found } => {
                write!(f, "invalid ELF data encoding: {found}")
            }
            Self::ClassMismatch { expected, found } => {
                write!(f, "file class mismatch: expected {expected}, found {found}")
            }
            Self::EndianMismatch { expected, found } => write!(
                f,
                "file endian mismatch: expected {expected}, found {found}"
            ),
            Self::InvalidVersion => f.write_str("invalid ELF version"),
            Self::ArchMismatch { expected, found } => write!(
                f,
                "file arch mismatch: expected {}, found {}",
                expected, found,
            ),
            Self::InvalidFlags {
                machine,
                flags,
                detail,
            } => write!(
                f,
                "invalid ELF header flags for {machine}: 0x{flags:x} ({detail})"
            ),
            Self::UnexpectedFileType { expected, found } => {
                f.write_str("file type mismatch: expected ")?;
                for (index, file_type) in expected.iter().enumerate() {
                    if index != 0 {
                        f.write_str(" or ")?;
                    }
                    Display::fmt(file_type, f)?;
                }
                write!(f, ", found {found}")
            }
            Self::ObjectDisabled => {
                f.write_str("file type ET_REL requires enabling the `object` feature")
            }
        }
    }
}

/// Structured section-header parsing error details.
#[derive(Debug)]
pub enum ShdrError {
    /// A section-header table was required but not present.
    MissingSectionHeaders,
    /// A relocatable object has no symbol table.
    MissingSymbolTable,
    /// The section header entry size does not match the selected ELF layout.
    InvalidEntrySize {
        /// Entry size required by the selected ELF layout.
        expected: usize,
        /// Entry size found in the ELF header.
        found: usize,
    },
    /// The section header table is malformed.
    Malformed {
        /// Static detail describing why the section headers are malformed.
        detail: &'static str,
    },
}

impl ShdrError {
    #[inline]
    #[cfg_attr(not(feature = "object"), allow(dead_code))]
    pub(crate) const fn malformed(detail: &'static str) -> Self {
        Self::Malformed { detail }
    }
}

impl Display for ShdrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingSymbolTable => f.write_str("object file is missing a symbol table"),
            Self::MissingSectionHeaders => f.write_str("section header table is missing"),
            Self::InvalidEntrySize { expected, found } => write!(
                f,
                "section header entry size mismatch: expected {expected}, found {found}"
            ),
            Self::Malformed { detail } => f.write_str(detail),
        }
    }
}

/// Structured program-header parsing error details.
#[derive(Debug)]
pub enum PhdrError {
    /// The program header entry size does not match the selected ELF layout.
    InvalidEntrySize {
        /// Entry size required by the selected ELF layout.
        expected: usize,
        /// Entry size found in the ELF header.
        found: usize,
    },
    /// The program header table is malformed.
    Malformed {
        /// Static detail describing why the program headers are malformed.
        detail: &'static str,
    },
    /// A `PT_LOAD` segment cannot be mapped with the selected page size.
    PageAlignmentMismatch {
        /// Loader page size used for validation.
        page_size: usize,
    },
    /// A dynamic image was expected to carry `PT_DYNAMIC`.
    MissingDynamicSection,
}

impl PhdrError {
    #[inline]
    pub(crate) const fn malformed(detail: &'static str) -> Self {
        Self::Malformed { detail }
    }
}

impl Display for PhdrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEntrySize { expected, found } => write!(
                f,
                "program header entry size mismatch: expected {expected}, found {found}"
            ),
            Self::Malformed { detail } => f.write_str(detail),
            Self::PageAlignmentMismatch { page_size } => write!(
                f,
                "program headers are not compatible with page size {page_size}"
            ),
            Self::MissingDynamicSection => f.write_str("program headers do not contain PT_DYNAMIC"),
        }
    }
}

/// Why a [`RelocationFailure`] occurred.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RelocReason {
    /// The referenced symbol could not be resolved.
    UnknownSymbol,
    /// The relocation type is unsupported.
    Unsupported,
    /// The TLS module ID is unavailable.
    MissingTlsModuleId,
    /// The TLS offset from the thread pointer is unavailable.
    MissingTlsTpOffset,
    /// The value does not fit in the target field.
    #[cfg(feature = "object")]
    ValueOutOfRange,
    /// The symbol is defined in a section that was not mapped.
    #[cfg(feature = "object")]
    UnmappedSection,
}

impl Display for RelocReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownSymbol => f.write_str("unknown symbol"),
            Self::Unsupported => f.write_str("unsupported relocation"),
            Self::MissingTlsModuleId => f.write_str("TLS module id is unavailable"),
            Self::MissingTlsTpOffset => f.write_str("TLS thread-pointer offset is unavailable"),
            #[cfg(feature = "object")]
            Self::UnmappedSection => f.write_str("symbol is defined in an unmapped section"),
            #[cfg(feature = "object")]
            Self::ValueOutOfRange => f.write_str("out of range integral type conversion attempted"),
        }
    }
}

/// Details of a failed relocation or object symbol resolution.
#[derive(Debug)]
#[non_exhaustive]
pub struct RelocationFailure {
    /// Name of the image being relocated.
    pub file: Box<[u8]>,
    /// Relocation type name or `"object symbol"` during object symbol resolution.
    pub r_type: &'static str,
    /// Name of the referenced symbol, if any.
    pub symbol: Option<Box<[u8]>>,
    /// Cause of the failure.
    pub reason: RelocReason,
}

impl Display for RelocationFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} ({}): {}",
            self.file.escape_ascii(),
            self.r_type,
            self.reason
        )?;
        if let Some(symbol) = &self.symbol {
            write!(f, " '{}'", symbol.escape_ascii())?;
        }
        Ok(())
    }
}

/// Structured relocation error details.
#[derive(Debug)]
pub enum RelocationError {
    /// Detailed relocation context, formatted lazily in `Display`.
    Context(Box<RelocationFailure>),
    /// Lazy binding setup or runtime binding failed.
    LazyBinding(LazyBindingError),
    /// No GOT slot was reserved for this object symbol.
    MissingGotSlot {
        /// Symbol table index.
        index: usize,
    },
    /// No PLT entry was reserved for this object symbol.
    MissingPltEntry {
        /// Symbol table index.
        index: usize,
    },
}

impl Display for RelocationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Context(ctx) => Display::fmt(ctx, f),
            Self::LazyBinding(err) => {
                write!(f, "lazy binding failed: {err}")
            }
            Self::MissingGotSlot { index } => write!(f, "no GOT slot for symbol {index}"),
            Self::MissingPltEntry { index } => write!(f, "no PLT entry for symbol {index}"),
        }
    }
}

/// Structured lazy binding failure details.
#[derive(Debug)]
pub enum LazyBindingError {
    /// The image or configured binder does not support lazy binding.
    Unsupported,
    /// The image has no GOT/PLTGOT entry to install lazy binding state.
    MissingGotPlt,
    /// The lazy relocation index does not exist.
    IndexOutOfRange {
        /// Index requested in the PLT relocation table.
        index: usize,
    },
    /// The relocation is not a valid lazy PLT relocation.
    InvalidJumpSlot,
}

impl Display for LazyBindingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported => {
                f.write_str("lazy binding is not supported by this image or binder")
            }
            Self::MissingGotPlt => f.write_str("missing GOT/PLTGOT entry"),
            Self::IndexOutOfRange { index } => {
                write!(f, "PLT relocation index {index} is out of range")
            }
            Self::InvalidJumpSlot => f.write_str("invalid PLT relocation"),
        }
    }
}

/// Structured runtime code execution error details.
#[derive(Debug)]
pub enum CodeError {
    /// Native code execution is not supported for this target architecture.
    NativeUnsupported,
    /// The module or executor does not support GNU IFUNC resolution.
    IfuncUnsupported,
}

impl Display for CodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NativeUnsupported => {
                f.write_str("native code execution is not supported for this target architecture")
            }
            Self::IfuncUnsupported => f.write_str("GNU IFUNC resolution is unsupported"),
        }
    }
}

/// A required symbol was not exported by a module.
#[derive(Debug)]
#[non_exhaustive]
pub struct SymbolNotFound {
    /// Name of the module searched.
    pub module: Box<[u8]>,
    /// Requested symbol name.
    pub symbol: Box<[u8]>,
}

impl Display for SymbolNotFound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "symbol '{}' not found in '{}'",
            self.symbol.escape_ascii(),
            self.module.escape_ascii()
        )
    }
}

/// An invalid attempt to initialize a module.
#[derive(Debug)]
pub enum LifecycleError {
    /// A previous initialization attempt failed.
    InitializationFailed,
    /// The module has already been finalized.
    Finalized,
}

impl Display for LifecycleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InitializationFailed => f.write_str("module initialization previously failed"),
            Self::Finalized => f.write_str("cannot initialize a finalized module"),
        }
    }
}

/// An invalid input or layout encountered while building a shared object.
#[derive(Debug)]
pub enum DsoBuildError {
    /// The page size must be a nonzero power of two.
    InvalidPageSize {
        /// Supplied page size.
        size: usize,
    },
    /// An export name is empty or contains a NUL byte.
    InvalidExportName {
        /// Zero-based position in the export list.
        index: usize,
    },
    /// The export extends past the end of the text section.
    ExportOutOfBounds {
        /// Zero-based position in the export list.
        index: usize,
    },
    /// A layout calculation overflowed.
    Overflow {
        /// Value being computed.
        field: &'static str,
    },
    /// A value cannot be encoded in the destination format.
    OutOfRange {
        /// Required ELF class or integer type.
        target: &'static str,
    },
}

impl Display for DsoBuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPageSize { size } => {
                write!(f, "page size {size} must be a nonzero power of two")
            }
            Self::InvalidExportName { index } => {
                write!(f, "export {index} has an empty name or contains a NUL byte")
            }
            Self::ExportOutOfBounds { index } => {
                write!(f, "export {index} exceeds the text section")
            }
            Self::Overflow { field } => write!(f, "{field} overflow"),
            Self::OutOfRange { target } => write!(f, "value exceeds the {target} range"),
        }
    }
}

/// Structured user-defined error details.
#[derive(Debug)]
pub enum CustomError {
    /// A plain message supplied by the caller.
    Message(Cow<'static, str>),
    /// A user error object preserved for display, source chaining, and downcasting.
    Boxed(Box<dyn core::error::Error + Send + Sync + 'static>),
}

impl CustomError {
    /// Creates a custom error from a user-facing message.
    #[inline]
    pub fn message(msg: impl Into<Cow<'static, str>>) -> Self {
        Self::Message(msg.into())
    }

    /// Wraps a user error object without losing its concrete type.
    #[inline]
    pub fn boxed(error: impl core::error::Error + Send + Sync + 'static) -> Self {
        Self::Boxed(Box::new(error))
    }

    /// Attempts to borrow the boxed user error as a concrete type.
    #[inline]
    pub fn downcast_ref<T: core::error::Error + 'static>(&self) -> Option<&T> {
        match self {
            Self::Message(_) => None,
            Self::Boxed(error) => error.downcast_ref::<T>(),
        }
    }
}

impl Display for CustomError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Message(msg) => f.write_str(msg),
            Self::Boxed(error) => Display::fmt(error, f),
        }
    }
}

impl core::error::Error for CustomError {
    #[inline]
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Message(_) => None,
            Self::Boxed(error) => Some(&**error),
        }
    }
}

/// A dependency that the linker could not resolve.
#[derive(Debug)]
#[non_exhaustive]
pub struct UnresolvedDependency {
    /// Name of the module that requested the dependency.
    pub owner: Box<[u8]>,
    /// Dependency name from the module's `DT_NEEDED` entry.
    pub dependency: Box<[u8]>,
}

impl UnresolvedDependency {
    #[inline]
    pub(crate) fn new(owner: &[u8], dependency: &[u8]) -> Self {
        Self {
            owner: owner.into(),
            dependency: dependency.into(),
        }
    }
}

impl Display for UnresolvedDependency {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "unresolved dependency [{}] needed by [{}]",
            self.dependency.escape_ascii(),
            self.owner.escape_ascii()
        )
    }
}

/// Structured linker-context failure details.
#[derive(Debug)]
pub enum LinkContextError {
    /// A load transaction was used with a different context.
    ContextMismatch {
        /// Context that owns the load transaction.
        expected: ContextId,
        /// Context supplied for the operation.
        actual: ContextId,
    },
    /// A module id from one [`crate::LinkContext`] was used with another context.
    ModuleContextMismatch {
        /// The module id that failed the context check.
        id: ModuleId,
        /// The context that received the module id.
        expected: ContextId,
    },
    /// The module ID no longer identifies a loaded module in this context.
    StaleModuleId {
        /// The stale module id.
        id: ModuleId,
    },
    /// Module state changed after a load transaction was prepared.
    ModuleChanged {
        /// The stale module identity recorded by the transaction.
        id: ModuleId,
    },
    /// A source is already represented by another module instance.
    SourceOccupied {
        /// Identity of the conflicting source.
        source: ModuleSourceId,
    },
    /// The external module has not completed initialization.
    NotInitialized {
        /// Instance being registered.
        id: ModuleInstanceId,
    },
    /// An externally managed image with lazy binding cannot join a link context.
    LazyBindingImport {
        /// The image that uses lazy binding.
        id: ModuleInstanceId,
    },
    /// A graph dependency does not identify an available module instance.
    MissingDependency {
        /// Missing module instance.
        id: ModuleInstanceId,
    },
}

impl Display for LinkContextError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ContextMismatch { expected, actual } => write!(
                f,
                "load transaction belongs to link context {} but was used with context {}",
                expected, actual
            ),
            Self::ModuleContextMismatch { id, expected } => write!(
                f,
                "module id {} was used with link context {}",
                id, expected
            ),
            Self::StaleModuleId { id } => write!(f, "module id {} is stale", id),
            Self::ModuleChanged { id } => {
                write!(f, "module id {} changed before publication", id)
            }
            Self::SourceOccupied { source } => {
                write!(
                    f,
                    "module source {source:?} is occupied by another instance"
                )
            }
            Self::NotInitialized { id } => write!(f, "external module {id:?} is not initialized"),
            Self::LazyBindingImport { id } => {
                write!(f, "cannot share module {id:?} because it uses lazy binding")
            }
            Self::MissingDependency { id } => {
                write!(f, "module dependency {id:?} is not available")
            }
        }
    }
}

/// Structured linker error details.
#[derive(Debug)]
pub enum LinkerError {
    /// A dependency could not be resolved by the resolver callback.
    UnresolvedDependency(Box<UnresolvedDependency>),
    /// The root module could not be found by the resolver.
    RootNotFound {
        /// Root key supplied to the resolver.
        key: Box<[u8]>,
    },
    /// Committed linker context state rejected an operation.
    Context(Box<LinkContextError>),
}

impl LinkerError {
    #[inline]
    pub(crate) fn context(reason: LinkContextError) -> Self {
        Self::Context(Box::new(reason))
    }
}

impl Display for LinkerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnresolvedDependency(err) => Display::fmt(err, f),
            Self::RootNotFound { key } => {
                write!(f, "root module '{}' was not found", key.escape_ascii())
            }
            Self::Context(reason) => Display::fmt(reason, f),
        }
    }
}

/// Structured TLS error details.
#[derive(Debug)]
pub enum TlsError {
    /// TLS is disabled in this domain.
    Disabled,
    /// The resolver cannot allocate a new static TLS block.
    NoStaticAlloc,
    /// The resolver cannot bind TLS descriptors for the target runtime.
    NoTlsDesc,
    /// The default resolver has no thread storage backend for this build.
    NoThreadStorage,
    /// The registry ran out of module IDs or exhausted its generation counter.
    RegistryExhausted,
    /// The platform could not create or install thread-local storage.
    ThreadStorageFailed {
        /// Error code returned by the platform thread-storage operation.
        code: i32,
    },
    /// The image has no registered TLS module.
    MissingModule,
    /// The provider cannot accept an initialization template.
    PublishUnsupported,
    /// The module was registered with a different TLS runtime.
    RuntimeMismatch,
    /// The TLS image source can no longer provide template bytes.
    TemplateUnavailable,
    /// The TLS module ID is not registered.
    InvalidModuleId {
        /// Module ID that could not be found.
        mod_id: TlsModuleId,
    },
    /// The TLS segment metadata is invalid.
    InvalidInfo,
    /// The supplied module metadata does not match the registered module.
    ModuleMismatch,
}

impl Display for TlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Disabled => f.write_str("TLS is disabled in this domain"),
            Self::NoStaticAlloc => f.write_str("the resolver cannot allocate static TLS"),
            Self::NoTlsDesc => f.write_str("TLS descriptor binding is unsupported"),
            Self::NoThreadStorage => f.write_str("managed TLS requires std on Linux or Android"),
            Self::RegistryExhausted => f.write_str("TLS registry capacity exhausted"),
            Self::ThreadStorageFailed { code } => {
                write!(f, "TLS thread storage operation failed with error: {code}")
            }
            Self::MissingModule => f.write_str("image has no registered TLS module"),
            Self::PublishUnsupported => {
                f.write_str("TLS provider does not support template publication")
            }
            Self::RuntimeMismatch => f.write_str("TLS module belongs to a different runtime"),
            Self::TemplateUnavailable => f.write_str("TLS template image is no longer available"),
            Self::InvalidModuleId { mod_id } => {
                write!(f, "TLS module ID {mod_id} is not registered")
            }
            Self::InvalidInfo => f.write_str("TLS segment metadata is invalid"),
            Self::ModuleMismatch => {
                f.write_str("TLS module metadata does not match the registered module")
            }
        }
    }
}

/// Invalid or unsupported glibc dynamic-linker cache data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LdCacheError {
    /// Neither supported cache magic was found.
    InvalidMagic,
    /// The modern cache does not use format version 1.1.
    UnsupportedVersion,
    /// The modern cache has an invalid byte-order marker.
    InvalidByteOrder,
    /// A header, entry array or string table exceeds the input.
    Truncated,
    /// A string offset points outside the declared string table.
    InvalidStringOffset,
    /// A string has no NUL terminator within the string table.
    UnterminatedString,
    /// An entry has an empty or non-SONAME key, or a non-absolute path.
    InvalidEntry,
    /// A cache path cannot be represented by this platform's path type.
    InvalidPath,
}

impl Display for LdCacheError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidMagic => "unrecognized ld.so.cache magic",
            Self::UnsupportedVersion => "unsupported ld.so.cache version",
            Self::InvalidByteOrder => "invalid ld.so.cache byte order",
            Self::Truncated => "truncated ld.so.cache header or table",
            Self::InvalidStringOffset => "ld.so.cache string offset is outside the string table",
            Self::UnterminatedString => "unterminated ld.so.cache string",
            Self::InvalidEntry => "invalid ld.so.cache library name or path",
            Self::InvalidPath => "ld.so.cache path is not representable on this platform",
        })
    }
}

/// Details of incompatible runtime domains.
#[derive(Debug)]
pub struct DomainMismatchError {
    /// Runtime domain already selected for the operation.
    pub expected: DomainId,
    /// Runtime domain supplied by the incompatible module or loader.
    pub actual: DomainId,
}

/// Error types used throughout the `elf_loader` library.
/// These errors represent various failure conditions that can occur during
/// ELF file loading, parsing, and relocation operations.
#[derive(Debug)]
pub enum Error {
    /// An error occurred while importing a native host library.
    #[cfg(relink_host)]
    Host(Box<crate::host::HostError>),

    /// Modules from incompatible runtime domains were combined.
    DomainMismatch(Box<DomainMismatchError>),

    /// An error occurred while opening, reading, or writing ELF files.
    Io(IoError),

    /// An error occurred during memory mapping operations.
    Mmap(MmapError),

    /// An error occurred during dynamic library relocation.
    Relocation(RelocationError),

    /// An error occurred while parsing the dynamic section.
    Dynamic(DynamicError),

    /// An error occurred while parsing the ELF header.
    Ehdr(EhdrError),

    /// An error occurred while parsing a dynamic-linker cache.
    LdCache(LdCacheError),

    /// An error occurred while parsing section headers.
    Shdr(ShdrError),

    /// An error occurred while parsing program headers.
    Phdr(PhdrError),

    /// An error occurred while parsing ELF notes.
    Note(NoteError),

    /// An error occurred while resolving or publishing a module group.
    Linker(LinkerError),

    /// An error occurred while executing mapped code.
    Code(CodeError),

    /// A required symbol was not found.
    SymbolNotFound(Box<SymbolNotFound>),

    /// The module cannot be initialized in its current state.
    Lifecycle(LifecycleError),

    /// A shared object could not be built.
    DsoBuild(DsoBuildError),

    /// An error occurred in a user-defined callback or handler.
    Custom(CustomError),

    /// An error occurred during TLS (Thread Local Storage) processing.
    Tls(TlsError),
}

impl From<SymbolNotFound> for Error {
    fn from(err: SymbolNotFound) -> Self {
        Self::SymbolNotFound(Box::new(err))
    }
}

impl From<LifecycleError> for Error {
    fn from(err: LifecycleError) -> Self {
        Self::Lifecycle(err)
    }
}

impl From<DsoBuildError> for Error {
    fn from(err: DsoBuildError) -> Self {
        Self::DsoBuild(err)
    }
}

impl From<IoError> for Error {
    fn from(err: IoError) -> Self {
        Self::Io(err)
    }
}

impl From<MmapError> for Error {
    fn from(err: MmapError) -> Self {
        Self::Mmap(err)
    }
}

impl From<RelocationFailure> for RelocationError {
    fn from(err: RelocationFailure) -> Self {
        Self::Context(Box::new(err))
    }
}

impl From<RelocationError> for Error {
    fn from(err: RelocationError) -> Self {
        Self::Relocation(err)
    }
}

impl From<RelocationFailure> for Error {
    fn from(err: RelocationFailure) -> Self {
        RelocationError::from(err).into()
    }
}

impl From<RelocTableError> for DynamicError {
    fn from(reason: RelocTableError) -> Self {
        Self::InvalidRelocTable(Box::new(reason))
    }
}

impl From<RelocTableError> for Error {
    fn from(err: RelocTableError) -> Self {
        DynamicError::from(err).into()
    }
}

impl From<DynamicError> for Error {
    fn from(err: DynamicError) -> Self {
        Self::Dynamic(err)
    }
}

impl From<LdCacheError> for Error {
    fn from(err: LdCacheError) -> Self {
        Self::LdCache(err)
    }
}

impl From<EhdrError> for Error {
    fn from(err: EhdrError) -> Self {
        Self::Ehdr(err)
    }
}

impl From<ShdrError> for Error {
    fn from(err: ShdrError) -> Self {
        Self::Shdr(err)
    }
}

impl From<PhdrError> for Error {
    fn from(err: PhdrError) -> Self {
        Self::Phdr(err)
    }
}

impl From<NoteError> for Error {
    fn from(err: NoteError) -> Self {
        Self::Note(err)
    }
}

impl From<LinkerError> for Error {
    fn from(err: LinkerError) -> Self {
        Self::Linker(err)
    }
}

impl From<CodeError> for Error {
    fn from(err: CodeError) -> Self {
        Self::Code(err)
    }
}

impl From<CustomError> for Error {
    fn from(err: CustomError) -> Self {
        Self::Custom(err)
    }
}

impl From<TlsError> for Error {
    fn from(err: TlsError) -> Self {
        Self::Tls(err)
    }
}

impl Display for DomainMismatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "runtime domain {} cannot be linked into runtime domain {}",
            self.actual, self.expected
        )
    }
}

impl Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DomainMismatch(err) => Display::fmt(err, f),
            #[cfg(relink_host)]
            Self::Host(err) => write!(f, "Host library error: {err}"),
            Self::Io(err) => write!(f, "I/O error: {err}"),
            Self::Mmap(err) => write!(f, "Memory mapping error: {err}"),
            Self::Relocation(err) => write!(f, "Relocation error: {err}"),
            Self::Dynamic(err) => write!(f, "Dynamic section parsing error: {err}"),
            Self::Ehdr(err) => write!(f, "ELF header parsing error: {err}"),
            Self::LdCache(err) => write!(f, "Dynamic-linker cache parsing error: {err}"),
            Self::Shdr(err) => write!(f, "Section header parsing error: {err}"),
            Self::Phdr(err) => write!(f, "Program header parsing error: {err}"),
            Self::Note(err) => write!(f, "ELF note parsing error: {err}"),
            Self::Linker(err) => write!(f, "Linker error: {err}"),
            Self::Code(err) => write!(f, "Code execution error: {err}"),
            Self::SymbolNotFound(err) => Display::fmt(err, f),
            Self::Lifecycle(err) => write!(f, "Module lifecycle error: {err}"),
            Self::DsoBuild(err) => write!(f, "DSO build error: {err}"),
            Self::Custom(err) => write!(f, "Custom error: {err}"),
            Self::Tls(err) => write!(f, "TLS error: {err}"),
        }
    }
}

impl core::error::Error for IoError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::ReadOutOfBounds(err) => Some(err.as_ref()),
            _ => None,
        }
    }
}

impl core::error::Error for ReadBoundsError {}
impl core::error::Error for MmapError {}
impl core::error::Error for RelocTableError {}
impl core::error::Error for MalformedTableError {}
impl core::error::Error for DynamicError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::InvalidRelocTable(err) => Some(err.as_ref()),
            Self::MalformedTable(err) => Some(err.as_ref()),
            _ => None,
        }
    }
}

impl core::error::Error for NoteError {}
impl core::error::Error for EhdrError {}
impl core::error::Error for ShdrError {}
impl core::error::Error for PhdrError {}
impl core::error::Error for RelocReason {}
impl core::error::Error for RelocationFailure {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(&self.reason)
    }
}

impl core::error::Error for RelocationError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Context(err) => Some(err.as_ref()),
            Self::LazyBinding(err) => Some(err),
            _ => None,
        }
    }
}

impl core::error::Error for LazyBindingError {}
impl core::error::Error for CodeError {}
impl core::error::Error for SymbolNotFound {}
impl core::error::Error for LifecycleError {}
impl core::error::Error for DsoBuildError {}
impl core::error::Error for UnresolvedDependency {}
impl core::error::Error for LinkContextError {}
impl core::error::Error for LinkerError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::UnresolvedDependency(err) => Some(err.as_ref()),
            Self::Context(err) => Some(err.as_ref()),
            _ => None,
        }
    }
}

impl core::error::Error for TlsError {}
impl core::error::Error for LdCacheError {}
impl core::error::Error for DomainMismatchError {}
impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            #[cfg(relink_host)]
            Self::Host(err) => Some(err.as_ref()),
            Self::DomainMismatch(err) => Some(err.as_ref()),
            Self::Io(err) => Some(err),
            Self::Mmap(err) => Some(err),
            Self::Relocation(err) => Some(err),
            Self::Dynamic(err) => Some(err),
            Self::Ehdr(err) => Some(err),
            Self::LdCache(err) => Some(err),
            Self::Shdr(err) => Some(err),
            Self::Phdr(err) => Some(err),
            Self::Note(err) => Some(err),
            Self::Linker(err) => Some(err),
            Self::Code(err) => Some(err),
            Self::SymbolNotFound(err) => Some(err.as_ref()),
            Self::Lifecycle(err) => Some(err),
            Self::DsoBuild(err) => Some(err),
            Self::Custom(err) => core::error::Error::source(err),
            Self::Tls(err) => Some(err),
        }
    }
}

#[cold]
#[inline(never)]
pub(crate) fn relocate_context_error(
    file: &[u8],
    r_type: &'static str,
    symbol: Option<&[u8]>,
    reason: RelocReason,
) -> Error {
    RelocationFailure {
        file: file.into(),
        r_type,
        symbol: symbol.map(Into::into),
        reason,
    }
    .into()
}
