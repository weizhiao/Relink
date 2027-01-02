#[cfg(feature = "version")]
use crate::elf::SymbolTableView;
use crate::{
    ByteRepr, DynamicError, Result,
    elf::{ElfDataEncoding, ElfDynamicTag, ElfLayout, ElfStringTable, hash::sysv_hash},
    memory::{ImageMemoryExt, MappedView, RegionAccess, VmAddr, VmOffset},
    segment::ElfSegments,
};
use alloc::vec::Vec;
use core::{fmt, mem::size_of};
use elf::abi;

const VERSION_CURRENT: u16 = 1;
const VER_FLG_BASE: u16 = 0x1;

#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct VerDef {
    pub(crate) vd_version: u16,
    pub(crate) vd_flags: u16,
    pub(crate) vd_ndx: u16,
    pub(crate) vd_cnt: u16,
    pub(crate) vd_hash: u32,
    pub(crate) vd_aux: u32,
    pub(crate) vd_next: u32,
}

impl VerDef {
    #[inline]
    pub(crate) fn index(self, encoding: ElfDataEncoding) -> usize {
        (encoding.u16(self.vd_ndx) & abi::VER_NDX_VERSION) as usize
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct VerDefAux {
    pub(crate) vda_name: u32,
    pub(crate) vda_next: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct VerNeed {
    vn_version: u16,
    pub(crate) vn_cnt: u16,
    vn_file: u32,
    pub(crate) vn_aux: u32,
    pub(crate) vn_next: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct VerNeedAux {
    vna_hash: u32,
    vna_flags: u16,
    vna_other: u16,
    pub(crate) vna_name: u32,
    pub(crate) vna_next: u32,
}

impl VerNeedAux {
    #[inline]
    pub(crate) fn index(self, encoding: ElfDataEncoding) -> usize {
        (encoding.u16(self.vna_other) & abi::VER_NDX_VERSION) as usize
    }
}

// Safety: these ELF records contain only integer fields, have no
// padding, and accept every possible bit pattern.
unsafe impl ByteRepr for VerDef {}
unsafe impl ByteRepr for VerDefAux {}
unsafe impl ByteRepr for VerNeed {}
unsafe impl ByteRepr for VerNeedAux {}

#[derive(Clone, Copy)]
struct VersionIndex(u16);

impl VersionIndex {
    #[inline]
    fn index(self) -> usize {
        (self.0 & abi::VER_NDX_VERSION) as usize
    }

    #[inline]
    fn is_hidden(self) -> bool {
        (self.0 & abi::VER_NDX_HIDDEN) != 0
    }
}

struct VersionIndexTable(MappedView<u16>);

impl VersionIndexTable {
    #[inline]
    fn get<L: ElfLayout>(&self, symbol_index: usize) -> Option<VersionIndex> {
        self.0
            .as_slice()
            .get(symbol_index)
            .copied()
            .map(|id| VersionIndex(L::DATA_ENCODING.u16(id)))
    }
}

struct Version {
    name: &'static [u8],
    hash: u32,
}

pub(crate) struct ELFVersion {
    version_ids: VersionIndexTable,
    versions: Vec<Option<Version>>,
}

impl ELFVersion {
    pub(crate) fn new<L: ElfLayout, R: RegionAccess>(
        version_ids: Option<VmOffset>,
        verneeds: Option<VmOffset>,
        verdefs: Option<VmOffset>,
        strtab: &ElfStringTable<'static>,
        segments: &ElfSegments<R>,
    ) -> Result<Option<Self>> {
        let Some(offset) = version_ids else {
            return Ok(None);
        };

        let version_ids = VersionIndexTable(segments.read_tail_view(offset)?);
        let mut versions = Vec::new();
        versions.resize_with(2, || None);

        if let Some(offset) = verneeds {
            parse_verneeds(
                L::DATA_ENCODING,
                segments.base() + offset,
                strtab,
                segments,
                &mut versions,
            )?;
        }
        if let Some(offset) = verdefs {
            parse_verdefs(
                L::DATA_ENCODING,
                segments.base() + offset,
                strtab,
                segments,
                &mut versions,
            )?;
        }

        Ok(Some(Self {
            version_ids,
            versions,
        }))
    }

    #[inline]
    fn version(&self, index: usize) -> Option<&Version> {
        self.versions.get(index)?.as_ref()
    }
}

fn read_record<T: ByteRepr, R: RegionAccess>(
    segments: &ElfSegments<R>,
    addr: VmAddr,
    tag: ElfDynamicTag,
    detail: &'static str,
) -> Result<T> {
    if !segments.contains_range(addr, size_of::<T>()) {
        return Err(DynamicError::malformed_table(tag, detail).into());
    }
    unsafe { segments.read_value(addr) }
}

fn insert_version(versions: &mut Vec<Option<Version>>, index: usize, version: Version) {
    if versions.len() <= index {
        versions.resize_with(index + 1, || None);
    }
    versions[index] = Some(version);
}

fn parse_verdefs<R: RegionAccess>(
    encoding: ElfDataEncoding,
    mut addr: VmAddr,
    strtab: &ElfStringTable<'static>,
    segments: &ElfSegments<R>,
    versions: &mut Vec<Option<Version>>,
) -> Result<()> {
    loop {
        let verdef: VerDef = read_record(
            segments,
            addr,
            ElfDynamicTag::VERDEF,
            "entry is outside mapped ELF segments",
        )?;

        if encoding.u16(verdef.vd_flags) & VER_FLG_BASE == 0 {
            let aux: VerDefAux = read_record(
                segments,
                addr + VmOffset::new(encoding.u32(verdef.vd_aux) as usize),
                ElfDynamicTag::VERDEF,
                "auxiliary entry is outside mapped ELF segments",
            )?;
            insert_version(
                versions,
                verdef.index(encoding),
                Version {
                    name: strtab
                        .get_cstr(encoding.u32(aux.vda_name) as usize)
                        .to_bytes(),
                    hash: encoding.u32(verdef.vd_hash),
                },
            );
        }

        if verdef.vd_next == 0 {
            break;
        }
        addr = addr + VmOffset::new(encoding.u32(verdef.vd_next) as usize);
    }
    Ok(())
}

fn parse_verneeds<R: RegionAccess>(
    encoding: ElfDataEncoding,
    mut addr: VmAddr,
    strtab: &ElfStringTable<'static>,
    segments: &ElfSegments<R>,
    versions: &mut Vec<Option<Version>>,
) -> Result<()> {
    let mut verneed: VerNeed = read_record(
        segments,
        addr,
        ElfDynamicTag::VERNEED,
        "entry is outside mapped ELF segments",
    )?;
    if encoding.u16(verneed.vn_version) != VERSION_CURRENT {
        return Err(DynamicError::malformed_table(
            ElfDynamicTag::VERNEED,
            "entry has an unsupported revision",
        )
        .into());
    }

    loop {
        let mut aux_addr = addr + VmOffset::new(encoding.u32(verneed.vn_aux) as usize);
        loop {
            let aux: VerNeedAux = read_record(
                segments,
                aux_addr,
                ElfDynamicTag::VERNEED,
                "auxiliary entry is outside mapped ELF segments",
            )?;
            insert_version(
                versions,
                aux.index(encoding),
                Version {
                    name: strtab
                        .get_cstr(encoding.u32(aux.vna_name) as usize)
                        .to_bytes(),
                    hash: encoding.u32(aux.vna_hash),
                },
            );

            if aux.vna_next == 0 {
                break;
            }
            aux_addr = aux_addr + VmOffset::new(encoding.u32(aux.vna_next) as usize);
        }

        if verneed.vn_next == 0 {
            break;
        }
        addr = addr + VmOffset::new(encoding.u32(verneed.vn_next) as usize);
        verneed = read_record(
            segments,
            addr,
            ElfDynamicTag::VERNEED,
            "entry is outside mapped ELF segments",
        )?;
    }
    Ok(())
}

#[derive(Clone)]
pub(crate) struct SymbolVersion<'a> {
    name: &'a [u8],
    hash: u32,
    hidden: bool,
}

impl fmt::Debug for SymbolVersion<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SymbolVersion")
            .field("name", &self.name.escape_ascii())
            .field("hash", &format_args!("0x{:x}", self.hash))
            .field("hidden", &self.hidden)
            .finish()
    }
}

impl<'a> SymbolVersion<'a> {
    pub(crate) fn new(name: &'a [u8]) -> Self {
        Self {
            name,
            hash: sysv_hash(name),
            hidden: true,
        }
    }

    pub(crate) const fn accepts_unversioned(&self) -> bool {
        !self.hidden
    }

    #[inline]
    pub(crate) const fn name(&self) -> &'a [u8] {
        self.name
    }
}

#[cfg(feature = "version")]
impl<'symtab, L: ElfLayout> SymbolTableView<'symtab, L> {
    pub(crate) fn get_requirement(&self, sym_idx: usize) -> Option<SymbolVersion<'symtab>> {
        let gnu_version = self.version?;
        let version_index = gnu_version.version_ids.get::<L>(sym_idx)?;
        if version_index.index() <= 1 {
            return None;
        }
        let version = gnu_version.version(version_index.index())?;
        Some(SymbolVersion {
            name: version.name,
            hash: version.hash,
            hidden: version_index.is_hidden(),
        })
    }

    pub(crate) fn check_match(&self, sym_idx: usize, requirement: Option<&SymbolVersion>) -> bool {
        let Some(gnu_version) = self.version else {
            return requirement.is_none_or(SymbolVersion::accepts_unversioned);
        };
        let Some(version_index) = gnu_version.version_ids.get::<L>(sym_idx) else {
            return false;
        };

        let index = version_index.index();
        let Some(requirement) = requirement else {
            return index <= 1 || !version_index.is_hidden();
        };
        if index <= 1 {
            return requirement.accepts_unversioned();
        }

        gnu_version.version(index).is_some_and(|definition| {
            definition.hash == requirement.hash && definition.name == requirement.name
        })
    }
}
