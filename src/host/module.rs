use super::{
    error::metadata,
    memory::HostMemory,
    native::{NativeLibrary, NativeMap},
};
use crate::{
    Domain, Result,
    arch::NativeArch,
    elf::{ElfPhdr, ElfSymbol, ElfSymbolType},
    image::{ExportTable, Module, ModuleHandle, ModuleSearch, ModuleState, SyntheticModule},
    input::{ModuleSourceId, Path},
    memory::{ImageMemory, VmAddr, VmOffset},
    runtime::CodeContext,
    sync::Arc,
    tls::{DefaultTlsResolver, TlsModule, TlsRegistration},
};
use alloc::boxed::Box;
use core::{ffi::c_void, ptr::NonNull};

struct HostPhdrs {
    table: NonNull<[ElfPhdr]>,
    // Pins the native mapping. The kernel retains the vDSO for the process lifetime.
    _library: Option<Arc<NativeLibrary>>,
}

// SAFETY: the pinned table is immutable and readable from any thread.
unsafe impl Send for HostPhdrs {}
unsafe impl Sync for HostPhdrs {}

/// An ELF shared object retained by the native loader.
///
/// Convert it into a [`ModuleHandle`] to share it across scopes or link contexts.
pub struct HostModule {
    pub(super) inner: SyntheticModule,
    pub(super) search: ModuleSearch,
    pub(super) needed: Box<[Box<[u8]>]>,
    pub(super) link_map: VmAddr,
    phdrs: HostPhdrs,
}

impl HostModule {
    /// The program headers must remain immutable and readable while `library` is
    /// retained, or for the process lifetime when importing the vDSO.
    pub(super) unsafe fn new(
        domain: &Domain<NativeArch, DefaultTlsResolver>,
        name: Box<[u8]>,
        map: &NativeMap<'_>,
        path: &Path,
        phdrs: &[ElfPhdr],
        tls: Option<TlsRegistration>,
        library: Option<Arc<NativeLibrary>>,
    ) -> Result<Self> {
        let memory = HostMemory::new(map.base, phdrs)?;
        let dynamic = memory.dynamic(path, phdrs)?;
        let link_map = VmAddr::from_ptr(map.raw.as_ptr());
        let source =
            ModuleSourceId::opaque(u64::from_be_bytes(*b"host.dso"), link_map.get() as u64);
        let mut inner = SyntheticModule::from_exports(domain, name, source, dynamic.exports);
        if let Some(tls) = tls {
            inner = inner.with_tls(tls)?;
        }
        Ok(Self {
            inner: inner.with_memory(memory),
            search: dynamic.search,
            needed: dynamic.needed,
            link_map,
            phdrs: HostPhdrs {
                table: NonNull::from(phdrs),
                _library: library,
            },
        })
    }

    /// Returns the opened path, SONAME and dependency search paths.
    pub fn search(&self) -> &ModuleSearch {
        &self.search
    }

    /// Iterates over direct dependency names in `DT_NEEDED` order.
    pub fn needed_libs(&self) -> impl ExactSizeIterator<Item = &[u8]> {
        self.needed.iter().map(Box::as_ref)
    }

    /// Borrows the native program header table for the lifetime of this module borrow.
    pub fn phdrs(&self) -> &[ElfPhdr] {
        unsafe { self.phdrs.table.as_ref() }
    }

    /// Borrows the native link map as an opaque pointer, valid while the module is retained.
    pub fn link_map(&self) -> *mut c_void {
        self.link_map.as_mut_ptr()
    }
}

impl Module for HostModule {
    fn name(&self) -> &[u8] {
        self.inner.name()
    }

    fn search(&self) -> Option<&ModuleSearch> {
        Some(&self.search)
    }

    fn exports(&self) -> &ExportTable {
        self.inner.exports()
    }

    fn memory(&self) -> &dyn ImageMemory {
        self.inner.memory()
    }

    fn resolve_symbol(&self, symbol: &ElfSymbol) -> Result<VmAddr> {
        if symbol.symbol_type() == ElfSymbolType::GNU_IFUNC {
            // Only an IFUNC from the verified host export table can execute native code.
            let definition = self
                .exports()
                .symbols()
                .symbols
                .get(symbol.st_name())
                .filter(|def| def.symbol_type() == ElfSymbolType::GNU_IFUNC)
                .ok_or_else(|| metadata("unknown host IFUNC"))?;
            let resolver = if definition.st_shndx().is_abs() {
                VmAddr::new(definition.st_value())
            } else {
                self.memory().base() + VmOffset::new(definition.st_value())
            };
            return self
                .inner
                .executor
                .resolve_ifunc(CodeContext::new(self.name(), self.memory()), resolver);
        }
        self.inner.resolve_symbol(symbol)
    }

    fn tls(&self) -> Option<&TlsModule> {
        self.inner.tls()
    }

    fn state(&self) -> &ModuleState {
        self.inner.state()
    }
}

impl From<HostModule> for ModuleHandle {
    fn from(module: HostModule) -> Self {
        Self::new(module)
    }
}
