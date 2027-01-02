//! Read native ELF metadata through program headers.
use super::{error::metadata, memory::HostMemory};
use crate::{
    ByteRepr, IoError, PhdrError, Result,
    elf::{
        ElfDyn, ElfDynamicTag, ElfGnuHeader, ElfPhdr, ElfProgramType, ElfSymbol, ElfSymbolType,
        abi, parse_dynamic_entries,
        version::{VerDef, VerDefAux, VerNeed, VerNeedAux},
    },
    image::{ModuleSearch, SearchPathPool, SymbolMap, SymbolVersion, SyntheticSymbol},
    input::{ModulePath, Path},
    memory::{ImageMemory, ImageMemoryExt, VmAddr, VmOffset},
};
use alloc::{boxed::Box, collections::BTreeMap, vec::Vec};
use core::{ffi::CStr, mem::size_of};

pub(super) struct HostDynamic {
    pub(super) search: ModuleSearch,
    pub(super) needed: Box<[Box<[u8]>]>,
    pub(super) exports: SymbolMap,
}

impl HostMemory {
    pub(super) fn dynamic(&self, path: &Path, phdrs: &[ElfPhdr]) -> Result<HostDynamic> {
        let entries = self.read_dynamic_entries(phdrs)?;
        let dynamic = parse_dynamic_entries::<crate::arch::NativeArch>(&entries)?;
        let (strtab, string_size) = dynamic.strtab()?;
        let strings = self.read_array::<u8>(strtab, string_size)?;
        let symbol_count = self.symbol_count(dynamic.elf_hash_off, dynamic.gnu_hash_off)?;
        let symbols = self.read_array::<ElfSymbol>(dynamic.symtab()?, symbol_count)?;
        let version_ids = dynamic
            .version_ids_off
            .map(|address| self.read_array::<u16>(address.get(), symbol_count))
            .transpose()?;
        let versions = self.read_version_names(&entries)?;
        let mut exports = SymbolMap::empty();
        for (index, symbol) in symbols.iter().enumerate().skip(1) {
            if is_export(symbol) {
                let id = version_ids.as_ref().map(|ids| ids[index]);
                let version = export_version(id, &versions, &strings)?;
                let name = read_string(&strings, symbol.st_name())?;
                exports.insert(SyntheticSymbol::from_elf(name, symbol, version));
            }
        }

        let path = ModulePath::try_from(path).map_err(|_| IoError::NullByteInPath)?;
        let search = search_metadata(path, &entries, &strings)?;
        let needed = dynamic
            .needed_libs
            .iter()
            .map(|offset| Ok(Box::from(read_string(&strings, offset.get())?.to_bytes())))
            .collect::<Result<_>>()?;
        Ok(HostDynamic {
            search,
            needed,
            exports,
        })
    }

    fn read_dynamic_entries(&self, phdrs: &[ElfPhdr]) -> Result<Vec<ElfDyn>> {
        let header = phdrs
            .iter()
            .find(|header| header.program_type() == ElfProgramType::DYNAMIC)
            .ok_or(PhdrError::MissingDynamicSection)?;
        let count = ElfDyn::<crate::elf::NativeElfLayout>::entry_count(header.p_filesz())?;
        let mut entries = self.read_array::<ElfDyn>(header.p_vaddr().get(), count)?;
        if let Some(end) = entries
            .iter()
            .position(|entry| entry.tag() == ElfDynamicTag::NULL)
        {
            entries.truncate(end + 1);
        }
        // Some native loaders rewrite these pointer tags to absolute addresses in place.
        for entry in &mut entries {
            if matches!(
                entry.tag(),
                ElfDynamicTag::STRTAB
                    | ElfDynamicTag::SYMTAB
                    | ElfDynamicTag::HASH
                    | ElfDynamicTag::GNU_HASH
                    | ElfDynamicTag::VERSYM
                    | ElfDynamicTag::VERDEF
                    | ElfDynamicTag::VERNEED
            ) && self.host_ptr_range(VmAddr::new(entry.value()), 1).is_some()
            {
                entry.set_value(entry.value() - self.base().get());
            }
        }
        Ok(entries)
    }

    fn symbol_count(&self, sysv_hash: Option<usize>, gnu_hash: Option<usize>) -> Result<usize> {
        if let Some(address) = sysv_hash {
            let header = self.read_array::<u32>(address, 2)?;
            // SysV has one chain entry per dynamic symbol, including the null symbol.
            Ok(header[1] as usize)
        } else if let Some(address) = gnu_hash {
            self.gnu_symbol_count(address)
        } else {
            Err(crate::DynamicError::MissingHashTable.into())
        }
    }

    fn gnu_symbol_count(&self, address: usize) -> Result<usize> {
        let header = self.read_record::<ElfGnuHeader>(address)?;
        let bloom_address = address + size_of::<ElfGnuHeader>();
        let bloom_size = header.nbloom as usize * size_of::<usize>();
        let buckets_address = bloom_address + bloom_size;
        let buckets = self.read_array::<u32>(buckets_address, header.nbucket as usize)?;
        let symbol_offset = header.symbias as usize;
        // Chains follow symbol order; walking the final bucket gives the table's end.
        let mut symbol_index = buckets.into_iter().max().unwrap_or(0) as usize;
        if symbol_index == 0 {
            return Ok(symbol_offset);
        }
        let buckets_size = header.nbucket as usize * size_of::<u32>();
        let chains_address = buckets_address + buckets_size;
        loop {
            let chain_offset = (symbol_index - symbol_offset) * size_of::<u32>();
            let chain_address = chains_address + chain_offset;
            let hash = self.read_record::<u32>(chain_address)?;
            symbol_index += 1;
            if hash & 1 != 0 {
                return Ok(symbol_index);
            }
        }
    }

    fn read_version_names(&self, entries: &[ElfDyn]) -> Result<BTreeMap<usize, usize>> {
        let mut names = BTreeMap::new();
        if let Some(mut addr) = dynamic_value(entries, ElfDynamicTag::VERDEF) {
            let count = dynamic_value(entries, ElfDynamicTag::VERDEFNUM)
                .ok_or_else(|| metadata("missing DT_VERDEFNUM"))?;
            for _ in 0..count {
                let def = self.read_record::<VerDef>(addr)?;
                if def.vd_flags & abi::VER_FLG_BASE == 0 {
                    let aux = self.read_record::<VerDefAux>(addr + def.vd_aux as usize)?;
                    names.insert(
                        def.index(crate::elf::ElfDataEncoding::NATIVE),
                        aux.vda_name as usize,
                    );
                }
                addr += def.vd_next as usize;
            }
        }
        // An executable's copy-relocated definitions carry the provider's version index.
        if let Some(mut addr) = dynamic_value(entries, ElfDynamicTag::VERNEED) {
            let count = dynamic_value(entries, ElfDynamicTag::VERNEEDNUM)
                .ok_or_else(|| metadata("missing DT_VERNEEDNUM"))?;
            for _ in 0..count {
                let need = self.read_record::<VerNeed>(addr)?;
                let mut aux_addr = addr + need.vn_aux as usize;
                for _ in 0..need.vn_cnt {
                    let aux = self.read_record::<VerNeedAux>(aux_addr)?;
                    names.insert(
                        aux.index(crate::elf::ElfDataEncoding::NATIVE),
                        aux.vna_name as usize,
                    );
                    aux_addr += aux.vna_next as usize;
                }
                addr += need.vn_next as usize;
            }
        }
        Ok(names)
    }

    fn read_array<T: ByteRepr>(&self, address: usize, count: usize) -> Result<Vec<T>> {
        if count == 0 {
            return Ok(Vec::new());
        }
        let len = count
            .checked_mul(size_of::<T>())
            .ok_or(IoError::BufferTooLarge)?;
        let ptr = self
            .host_ptr_range(self.base() + VmOffset::new(address), len)
            .ok_or_else(|| metadata("ELF table outside image span"))?
            .cast::<T>();
        // The resident image supplies immutable native ELF metadata. ByteRepr
        // permits copying each record, including records with unaligned addresses.
        Ok((0..count)
            .map(|i| unsafe { ptr.as_ptr().add(i).read_unaligned() })
            .collect())
    }

    fn read_record<T: ByteRepr>(&self, address: usize) -> Result<T> {
        unsafe { self.read_value(self.base() + VmOffset::new(address)) }
    }
}

fn dynamic_value(entries: &[ElfDyn], tag: ElfDynamicTag) -> Option<usize> {
    entries
        .iter()
        .find(|entry| entry.tag() == tag)
        .map(ElfDyn::value)
}

fn export_version(
    id: Option<u16>,
    names: &BTreeMap<usize, usize>,
    strings: &[u8],
) -> Result<Option<SymbolVersion>> {
    let Some(id) = id else {
        return Ok(None);
    };
    let index = id & abi::VER_NDX_VERSION;
    if index <= abi::VER_NDX_GLOBAL {
        return Ok(None);
    }
    let offset = names
        .get(&(index as usize))
        .ok_or_else(|| metadata("missing export version name"))?;
    Ok(Some(SymbolVersion::new(
        read_string(strings, *offset)?.to_bytes(),
        id & abi::VER_NDX_HIDDEN == 0,
    )))
}

fn read_string(strings: &[u8], offset: usize) -> Result<&CStr> {
    CStr::from_bytes_until_nul(
        strings
            .get(offset..)
            .ok_or_else(|| metadata("string offset outside DT_STRTAB"))?,
    )
    .map_err(metadata)
}

fn is_export(symbol: &ElfSymbol) -> bool {
    symbol.is_exported()
        && match symbol.symbol_type() {
            ElfSymbolType::FUNC | ElfSymbolType::OBJECT | ElfSymbolType::TLS => true,
            ElfSymbolType::GNU_IFUNC => cfg!(any(target_env = "gnu", target_os = "android")),
            _ => false,
        }
}

fn search_metadata(path: ModulePath, entries: &[ElfDyn], strings: &[u8]) -> Result<ModuleSearch> {
    let string = |tag| {
        dynamic_value(entries, tag)
            .map(|offset| read_string(strings, offset).map(CStr::to_bytes))
            .transpose()
    };
    Ok(SearchPathPool::new().module_search(
        path,
        string(ElfDynamicTag::SONAME)?,
        string(ElfDynamicTag::RUNPATH)?,
        string(ElfDynamicTag::RPATH)?,
    ))
}
