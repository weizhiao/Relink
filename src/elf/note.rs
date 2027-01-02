//! ELF note header and note payload views.

use super::{ElfDataEncoding, ElfLayout, ElfPhdr, ElfProgramType, abi};
use crate::{
    NoteError, Result,
    input::{ElfReader, ElfReaderExt},
};
use alloc::{borrow::Cow, vec::Vec};
use core::mem::size_of;

const NOTE_ALIGN: usize = 4;
const NOTE_ALIGN_64: usize = 8;

/// An ELF note type, identified by its owner and the owner's type number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ElfNoteType<'a> {
    /// Owner name without a trailing NUL.
    pub name: &'a [u8],
    /// Owner-specific `n_type` value.
    pub ty: u32,
}

impl<'a> ElfNoteType<'a> {
    /// Creates a note type from an owner name without a trailing NUL and a type number.
    #[inline]
    pub const fn new(name: &'a [u8], ty: u32) -> Self {
        Self { name, ty }
    }
}

impl ElfNoteType<'static> {
    /// GNU build identifier.
    pub const GNU_BUILD_ID: Self = Self::new(b"GNU", abi::NT_GNU_BUILD_ID as u32);
    /// GNU program properties.
    pub const GNU_PROPERTY: Self = Self::new(b"GNU", abi::NT_GNU_PROPERTY_TYPE_0 as u32);
    /// MessagePack metadata for AMDGPU code objects V3 and later.
    pub const AMDGPU_METADATA: Self = Self::new(b"AMDGPU", 32);
}

pub(crate) fn find_note<'a, L: ElfLayout>(
    reader: &'a dyn ElfReader,
    phdrs: &[ElfPhdr<L>],
    note_type: ElfNoteType<'_>,
) -> Result<Option<Cow<'a, [u8]>>> {
    let mut buffer = Vec::new();
    for phdr in phdrs {
        if phdr.program_type() != ElfProgramType::NOTE || phdr.p_filesz() == 0 {
            continue;
        }
        let offset = phdr.p_offset();
        let len = phdr.p_filesz();
        let align = phdr.p_align();
        if let Some(bytes) = reader.borrow_bytes(offset, len)? {
            if let Some(desc) = ElfNotes::with_align(bytes, align)?
                .with_encoding(L::DATA_ENCODING)
                .find_desc(note_type)?
            {
                return Ok(Some(Cow::Borrowed(desc)));
            }
        } else {
            reader.read_into(offset, len, &mut buffer)?;
            if let Some(desc) = ElfNotes::with_align(&buffer, align)?
                .with_encoding(L::DATA_ENCODING)
                .find_desc(note_type)?
            {
                return Ok(Some(Cow::Owned(desc.to_vec())));
            }
        }
    }
    Ok(None)
}

/// ELF note header (`Elf_Nhdr`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct ElfNhdr {
    n_namesz: u32,
    n_descsz: u32,
    n_type: u32,
}

impl ElfNhdr {
    /// Creates an owned ELF note header.
    #[inline]
    pub const fn new(n_namesz: u32, n_descsz: u32, n_type: u32) -> Self {
        Self {
            n_namesz,
            n_descsz,
            n_type,
        }
    }

    /// Returns the note name size (`n_namesz`).
    #[inline]
    pub const fn n_namesz(&self) -> u32 {
        self.n_namesz
    }

    /// Returns the note descriptor size (`n_descsz`).
    #[inline]
    pub const fn n_descsz(&self) -> u32 {
        self.n_descsz
    }

    /// Returns the note type (`n_type`).
    ///
    /// The meaning of this value depends on the note name.
    #[inline]
    pub const fn n_type(&self) -> u32 {
        self.n_type
    }

    /// Sets the note name size (`n_namesz`).
    #[inline]
    pub const fn set_n_namesz(&mut self, n_namesz: u32) {
        self.n_namesz = n_namesz;
    }

    /// Sets the note descriptor size (`n_descsz`).
    #[inline]
    pub const fn set_n_descsz(&mut self, n_descsz: u32) {
        self.n_descsz = n_descsz;
    }

    /// Sets the note type (`n_type`).
    #[inline]
    pub const fn set_n_type(&mut self, n_type: u32) {
        self.n_type = n_type;
    }
}

/// A parsed ELF note view.
#[derive(Debug, Clone, Copy)]
pub struct ElfNote<'a> {
    header: ElfNhdr,
    name: &'a [u8],
    desc: &'a [u8],
}

impl<'a> ElfNote<'a> {
    /// Returns the parsed note header.
    #[inline]
    pub const fn header(&self) -> ElfNhdr {
        self.header
    }

    /// Returns the owner and type number used by `find_note`.
    #[inline]
    pub fn note_type(&self) -> ElfNoteType<'a> {
        ElfNoteType::new(self.name(), self.header.n_type())
    }

    /// Returns the raw note name bytes, including any trailing null bytes.
    #[inline]
    pub const fn name_bytes(&self) -> &'a [u8] {
        self.name
    }

    /// Returns the note name bytes with trailing null bytes removed.
    #[inline]
    pub fn name(&self) -> &'a [u8] {
        let mut name = self.name;
        while let [rest @ .., 0] = name {
            name = rest;
        }
        name
    }

    /// Returns the note descriptor bytes.
    #[inline]
    pub const fn desc(&self) -> &'a [u8] {
        self.desc
    }
}

/// Iterator over ELF notes contained in a section or segment payload.
#[derive(Debug, Clone)]
pub struct ElfNotes<'a> {
    bytes: &'a [u8],
    offset: usize,
    align: usize,
    encoding: ElfDataEncoding,
}

impl<'a> ElfNotes<'a> {
    /// Creates an iterator over ELF notes using the standard 4-byte alignment.
    #[inline]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            offset: 0,
            align: NOTE_ALIGN,
            encoding: ElfDataEncoding::NATIVE,
        }
    }

    /// Creates an iterator over ELF notes using a segment or section alignment.
    ///
    /// Values less than 4 are treated as 4. The supported alignments are 4 and 8.
    #[inline]
    pub fn with_align(bytes: &'a [u8], align: usize) -> Result<Self> {
        let align = match align {
            0..=NOTE_ALIGN => NOTE_ALIGN,
            NOTE_ALIGN_64 => NOTE_ALIGN_64,
            _ => return Err(NoteError::InvalidAlign { align }.into()),
        };
        Ok(Self {
            align,
            ..Self::new(bytes)
        })
    }

    /// Selects the byte order of note headers. Defaults to the host byte order.
    pub const fn with_encoding(mut self, encoding: ElfDataEncoding) -> Self {
        self.encoding = encoding;
        self
    }

    fn find_desc(self, note_type: ElfNoteType<'_>) -> Result<Option<&'a [u8]>> {
        for note in self {
            let note = note?;
            if note.note_type() == note_type {
                return Ok(Some(note.desc()));
            }
        }
        Ok(None)
    }

    #[inline]
    fn fail(&mut self, err: NoteError) -> Result<ElfNote<'a>> {
        self.offset = self.bytes.len();
        Err(err.into())
    }
}

impl<'a> Iterator for ElfNotes<'a> {
    type Item = Result<ElfNote<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        let offset = self.offset;
        if offset == self.bytes.len() {
            return None;
        }

        let Some(header_end) = offset.checked_add(size_of::<ElfNhdr>()) else {
            return Some(self.fail(NoteError::Overflow { offset }));
        };
        if header_end > self.bytes.len() {
            return Some(self.fail(NoteError::Truncated {
                offset,
                field: "header",
            }));
        }

        let (words, _) = self.bytes[offset..header_end].as_chunks::<4>();
        let header = ElfNhdr {
            n_namesz: self.encoding.read_u32(words[0]),
            n_descsz: self.encoding.read_u32(words[1]),
            n_type: self.encoding.read_u32(words[2]),
        };

        let name_start = header_end;
        let name_size = header.n_namesz() as usize;
        let Some(name_end) = name_start.checked_add(name_size) else {
            return Some(self.fail(NoteError::Overflow { offset }));
        };
        if name_end > self.bytes.len() {
            return Some(self.fail(NoteError::Truncated {
                offset,
                field: "name",
            }));
        }
        let name = &self.bytes[name_start..name_end];

        let Some(desc_start) = align_note(name_end, self.align) else {
            return Some(self.fail(NoteError::Overflow { offset }));
        };
        let desc_size = header.n_descsz() as usize;
        let Some(desc_end) = desc_start.checked_add(desc_size) else {
            return Some(self.fail(NoteError::Overflow { offset }));
        };
        if desc_end > self.bytes.len() {
            return Some(self.fail(NoteError::Truncated {
                offset,
                field: "descriptor",
            }));
        }
        let desc = &self.bytes[desc_start..desc_end];

        let Some(next) = align_note(desc_end, self.align) else {
            return Some(self.fail(NoteError::Overflow { offset }));
        };
        self.offset = next.min(self.bytes.len());

        Some(Ok(ElfNote { header, name, desc }))
    }
}

#[inline]
fn align_note(value: usize, align: usize) -> Option<usize> {
    debug_assert!(matches!(align, NOTE_ALIGN | NOTE_ALIGN_64));
    value
        .checked_add(align - 1)
        .map(|value| value & !(align - 1))
}
