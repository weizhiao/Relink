use super::{
    hash::{dynsym_bucket_count, sysv_hash_table_size, write_sysv_hash_table},
    layout::{
        DEFAULT_PAGE_SIZE, DEFAULT_TEXT_ALIGN, TEXT_SECTION_INDEX, align_up, align_up_checked,
        check_word_range, checked_add, checked_mul, dyn_size, is_64, sym_size,
    },
    string_table::StringTable,
    types::{DsoExport, DsoExportLayout, DsoImage, DsoSymbolBind, DsoSymbolKind},
    writer::{PhdrWrite, Writer},
};
use crate::{
    DsoBuildError, Result,
    elf::abi::{
        DF_BIND_NOW, DT_BIND_NOW, DT_FLAGS, DT_HASH, DT_NULL, DT_SONAME, DT_STRSZ, DT_STRTAB,
        DT_SYMENT, DT_SYMTAB, PF_R, PF_X, PT_DYNAMIC, PT_LOAD,
    },
    relocation::RelocationArch,
};
use alloc::{string::String, vec, vec::Vec};
use core::marker::PhantomData;

/// Builder for a minimal `ET_DYN` image with caller-provided exports.
#[derive(Clone, Debug)]
pub struct DsoBuilder<Arch: RelocationArch> {
    soname: String,
    page_size: usize,
    e_flags: u32,
    bind_now: bool,
    text: Vec<u8>,
    exports: Vec<DsoExport>,
    _arch: PhantomData<Arch>,
}

impl<Arch: RelocationArch> DsoBuilder<Arch> {
    /// Creates a shared object builder for `Arch`.
    #[inline]
    pub fn new(soname: impl Into<String>) -> Self {
        Self {
            soname: soname.into(),
            page_size: DEFAULT_PAGE_SIZE,
            e_flags: Arch::ELF_FLAGS,
            bind_now: false,
            text: Vec::new(),
            exports: Vec::new(),
            _arch: PhantomData,
        }
    }

    /// Overrides the segment page size/alignment used by the generated image.
    #[inline]
    pub fn with_page_size(mut self, page_size: usize) -> Self {
        self.page_size = page_size;
        self
    }

    /// Overrides the processor-specific ELF header flags (`e_flags`).
    ///
    /// Native RISC-V images default to the build target's floating-point ABI.
    /// For other RISC-V targets the default is soft-float. Set the flags to
    /// match the ABI of the supplied code when targeting a different ABI.
    #[inline]
    pub fn with_e_flags(mut self, flags: u32) -> Self {
        self.e_flags = flags;
        self
    }

    /// Emits `DT_BIND_NOW`/`DF_BIND_NOW`.
    #[inline]
    pub fn with_bind_now(mut self, bind_now: bool) -> Self {
        self.bind_now = bind_now;
        self
    }

    /// Replaces the text payload. Export offsets are interpreted relative to
    /// this payload.
    #[inline]
    pub fn with_text(mut self, text: impl Into<Vec<u8>>) -> Self {
        self.text = text.into();
        self
    }

    /// Appends bytes to the text payload and returns their text-relative offset.
    pub fn append_text(&mut self, bytes: &[u8], align: usize) -> usize {
        let align = align.max(1);
        let offset = align_up(self.text.len(), align);
        self.text.resize(offset, 0);
        self.text.extend_from_slice(bytes);
        offset
    }

    /// Appends and exports a function, returning its offset in the text payload.
    pub fn add_function(&mut self, name: impl Into<String>, code: &[u8]) -> usize {
        let offset = self.append_text(code, DEFAULT_TEXT_ALIGN);
        self.add_export(DsoExport::function(name, offset, code.len()));
        offset
    }

    /// Adds an already-laid-out export.
    #[inline]
    pub fn add_export(&mut self, export: DsoExport) {
        self.exports.push(export);
    }

    /// Builds the ELF image.
    ///
    /// # Errors
    /// Rejects page sizes other than nonzero powers of two, empty or NUL-containing
    /// export names, exports outside the text payload, and layout overflows.
    pub fn build(&self) -> Result<DsoImage> {
        validate_page_size(self.page_size)?;
        validate_exports(&self.text, &self.exports)?;

        let is_64 = is_64::<Arch::Layout>();
        let word_size = if is_64 { 8 } else { 4 };
        let ehdr_size: u16 = if is_64 { 64 } else { 52 };
        let phdr_size: u16 = if is_64 { 56 } else { 32 };
        let phnum = 2u16;

        let mut dynstr = StringTable::new();
        let soname_offset = dynstr.add(&self.soname);
        let mut name_offsets = Vec::with_capacity(self.exports.len());
        for export in &self.exports {
            name_offsets.push(dynstr.add(&export.name));
        }

        let dynsym_count = self.exports.len() + 1;
        let dynsym_size = checked_mul(dynsym_count, sym_size(is_64), "dynsym size")?;
        let hash_size = sysv_hash_table_size(dynsym_count, dynsym_bucket_count(dynsym_count))?;
        let dynamic_count = self.dynamic_entry_count();
        let dynamic_size = checked_mul(dynamic_count, dyn_size(is_64), "dynamic size")?;

        let mut cursor = usize::from(ehdr_size + phdr_size * phnum);
        cursor = align_up_checked(cursor, word_size)?;
        let dynstr_off = cursor;
        cursor = checked_add(cursor, dynstr.len(), "dynstr size")?;
        cursor = align_up_checked(cursor, word_size)?;
        let dynsym_off = cursor;
        cursor = checked_add(cursor, dynsym_size, "dynsym size")?;
        cursor = align_up_checked(cursor, 4)?;
        let hash_off = cursor;
        cursor = checked_add(cursor, hash_size, "hash size")?;
        cursor = align_up_checked(cursor, word_size)?;
        let dynamic_off = cursor;
        cursor = checked_add(cursor, dynamic_size, "dynamic size")?;
        cursor = align_up_checked(cursor, DEFAULT_TEXT_ALIGN)?;
        let text_off = cursor;
        cursor = checked_add(cursor, self.text.len(), "text size")?;
        let file_size = cursor;

        check_word_range::<Arch::Layout>(file_size)?;

        let mut bytes = vec![0; file_size];

        let mut out = Writer::new(&mut bytes);
        out.write_ehdr::<Arch::Layout>(Arch::MACHINE, self.e_flags, ehdr_size, phdr_size, phnum);
        out.write_phdr::<Arch::Layout>(PhdrWrite {
            p_type: PT_LOAD,
            p_flags: PF_R | PF_X,
            p_offset: 0,
            p_vaddr: 0,
            p_paddr: 0,
            p_filesz: file_size,
            p_memsz: file_size,
            p_align: self.page_size,
        })?;
        out.write_phdr::<Arch::Layout>(PhdrWrite {
            p_type: PT_DYNAMIC,
            p_flags: PF_R,
            p_offset: dynamic_off,
            p_vaddr: dynamic_off,
            p_paddr: dynamic_off,
            p_filesz: dynamic_size,
            p_memsz: dynamic_size,
            p_align: word_size,
        })?;

        bytes[dynstr_off..dynstr_off + dynstr.len()].copy_from_slice(dynstr.as_slice());

        let mut out = Writer::new(&mut bytes);
        // The zero-filled first entry is the reserved null symbol.
        out.seek(dynsym_off + sym_size(is_64));
        let mut layouts = Vec::with_capacity(self.exports.len());
        for (export, name_offset) in self.exports.iter().zip(name_offsets) {
            // validate_exports bounds the offset within the checked text range.
            let value = text_off + export.text_offset;
            out.write_symbol::<Arch::Layout>(
                name_offset,
                symbol_info(export.bind, export.kind),
                0,
                TEXT_SECTION_INDEX,
                value,
                export.size,
            )?;
            layouts.push(DsoExportLayout {
                name: export.name.clone(),
                text_offset: export.text_offset,
                value,
                size: export.size,
                kind: export.kind,
                bind: export.bind,
            });
        }

        let symbol_names = self.exports.iter().map(|export| export.name.as_str());
        write_sysv_hash_table::<Arch::Layout>(
            &mut bytes[hash_off..hash_off + hash_size],
            dynsym_count,
            dynsym_bucket_count(dynsym_count),
            symbol_names,
        );

        let mut out = Writer::new(&mut bytes);
        out.seek(dynamic_off);
        out.write_dyn::<Arch::Layout>(DT_STRTAB, dynstr_off)?;
        out.write_dyn::<Arch::Layout>(DT_STRSZ, dynstr.len())?;
        out.write_dyn::<Arch::Layout>(DT_SYMTAB, dynsym_off)?;
        out.write_dyn::<Arch::Layout>(DT_SYMENT, sym_size(is_64))?;
        out.write_dyn::<Arch::Layout>(DT_HASH, hash_off)?;
        out.write_dyn::<Arch::Layout>(DT_SONAME, soname_offset)?;
        if self.bind_now {
            out.write_dyn::<Arch::Layout>(DT_BIND_NOW, 0)?;
            out.write_dyn::<Arch::Layout>(DT_FLAGS, DF_BIND_NOW as usize)?;
        }
        out.write_dyn::<Arch::Layout>(DT_NULL, 0)?;

        bytes[text_off..text_off + self.text.len()].copy_from_slice(&self.text);

        Ok(DsoImage {
            soname: self.soname.clone(),
            bytes,
            exports: layouts,
        })
    }

    #[inline]
    const fn dynamic_entry_count(&self) -> usize {
        7 + if self.bind_now { 2 } else { 0 }
    }
}

#[inline]
const fn symbol_info(bind: DsoSymbolBind, kind: DsoSymbolKind) -> u8 {
    (bind.st_bind() << 4) | kind.st_type()
}

#[inline]
fn validate_page_size(page_size: usize) -> Result<()> {
    if !page_size.is_power_of_two() {
        return Err(DsoBuildError::InvalidPageSize { size: page_size }.into());
    }
    Ok(())
}

fn validate_exports(text: &[u8], exports: &[DsoExport]) -> Result<()> {
    for (index, export) in exports.iter().enumerate() {
        if export.name.is_empty() || export.name.as_bytes().contains(&0) {
            return Err(DsoBuildError::InvalidExportName { index }.into());
        }
        let end = checked_add(export.text_offset, export.size, "export range")?;
        if end > text.len() {
            return Err(DsoBuildError::ExportOutOfBounds { index }.into());
        }
    }
    Ok(())
}
