use super::{
    error::metadata,
    library::{NativeImage, NativeLibrary},
    memory::HostMemory,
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
use core::ptr::NonNull;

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
/// Use [`ModuleHandle`] for lookup scopes or [`crate::linker::ExternalModule`] to share it across contexts.
pub struct HostModule {
    pub(super) inner: SyntheticModule,
    pub(super) needed: Box<[Box<[u8]>]>,
    #[cfg(target_os = "linux")]
    pub(super) link_map: VmAddr,
    phdrs: HostPhdrs,
}

impl HostModule {
    /// The program headers must remain immutable and readable while `library` is
    /// retained, or for the process lifetime when importing the vDSO.
    pub(super) unsafe fn new(
        domain: &Domain<NativeArch, DefaultTlsResolver>,
        map: &NativeImage<'_>,
        path: &Path,
        tls: Option<TlsRegistration>,
        library: Option<Arc<NativeLibrary>>,
    ) -> Result<Self> {
        let phdrs = map.phdrs;
        let memory = HostMemory::new(map.base, phdrs)?;
        let dynamic = memory.dynamic(path, phdrs)?;
        #[cfg(target_os = "linux")]
        let identity = map.link_map.as_ptr() as usize;
        #[cfg(target_os = "android")]
        let identity = phdrs.as_ptr() as usize;
        let source = ModuleSourceId::opaque(u64::from_be_bytes(*b"host.dso"), identity as u64);
        let mut inner =
            SyntheticModule::from_exports(domain, dynamic.search, source, dynamic.exports);
        if let Some(tls) = tls {
            inner = inner.with_tls(tls)?;
        }
        Ok(Self {
            inner: inner.with_memory(memory),
            needed: dynamic.needed,
            #[cfg(target_os = "linux")]
            link_map: VmAddr::new(identity),
            phdrs: HostPhdrs {
                table: NonNull::from(phdrs),
                _library: library,
            },
        })
    }

    /// Returns the opened path, SONAME and dependency search paths.
    pub fn search(&self) -> &ModuleSearch {
        self.inner.search()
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
    #[cfg(target_os = "linux")]
    pub fn link_map(&self) -> *mut core::ffi::c_void {
        self.link_map.as_mut_ptr()
    }
}

impl Module for HostModule {
    fn search(&self) -> &ModuleSearch {
        self.inner.search()
    }

    fn exports(&self) -> &ExportTable {
        self.inner.exports()
    }

    fn memory(&self) -> &dyn ImageMemory {
        self.inner.memory()
    }

    unsafe fn resolve_symbol(&self, symbol: &ElfSymbol) -> Result<VmAddr> {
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
            return unsafe {
                self.inner.executor.resolve_ifunc(
                    CodeContext::new(self.search().name(), self.memory()),
                    resolver,
                )
            };
        }
        unsafe { self.inner.resolve_symbol(symbol) }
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
