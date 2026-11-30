//! Translate Relink TLS requests to the module registered by the native loader.
use super::{
    HostApi,
    api::TlsGetAddr,
    error::metadata,
    native::{NativeLibrary, NativeMap},
};
use crate::{
    Result, TlsError,
    arch::NativeArch,
    elf::{ElfPhdr, ElfProgramType},
    relocation::RelocationArch,
    sync::Arc,
    tls::{
        DefaultTlsResolver, TlsContext, TlsIndex, TlsInfo, TlsModuleId, TlsProvider,
        TlsRegistration,
    },
};
use core::ptr::NonNull;

pub(super) struct HostTls {
    _library: Arc<NativeLibrary>,
    mod_id: TlsModuleId,
    get_addr: TlsGetAddr,
    #[cfg(target_env = "gnu")]
    info: super::api::DlInfo,
}

impl HostTls {
    pub(super) unsafe fn register(
        api: &HostApi,
        library: &Arc<NativeLibrary>,
        map: &NativeMap<'_>,
        phdrs: &[ElfPhdr],
        resolver: &DefaultTlsResolver,
    ) -> Result<Option<TlsRegistration>> {
        let Some(header) = phdrs
            .iter()
            .find(|p| p.program_type() == ElfProgramType::TLS)
        else {
            return Ok(None);
        };
        let id = library.tls_module_id(api, map.base)?;
        if id == 0 {
            return Err(metadata("PT_TLS has no native module ID"));
        }
        let mod_id = TlsModuleId::new(id);
        let offset = api
            .tls_tp_offset
            .and_then(|query| unsafe { query(map.raw.as_ptr(), mod_id) });
        let provider = Self {
            _library: library.clone(),
            mod_id,
            get_addr: api.tls_get_addr,
            #[cfg(target_env = "gnu")]
            info: api.dlinfo,
        };
        // The retained library pins the native TLS registration for the provider.
        unsafe { resolver.register_provider(TlsInfo::new(header), offset, provider) }.map(Some)
    }
}

// SAFETY: the retained handle pins the native registration. The host supplies each
// thread's block; we translate IDs and the architecture's DTV bias at the boundary.
unsafe impl TlsProvider for HostTls {
    unsafe fn get_or_init(&self, _context: &TlsContext) -> Result<NonNull<u8>> {
        let index = TlsIndex {
            ti_module: self.mod_id,
            ti_offset: 0usize.wrapping_sub(NativeArch::TLS_DTV_OFFSET),
        };
        NonNull::new(unsafe { (self.get_addr)(&index) }).ok_or_else(|| {
            TlsError::InvalidModuleId {
                mod_id: self.mod_id,
            }
            .into()
        })
    }

    #[cfg(target_env = "gnu")]
    unsafe fn get(&self, _context: &TlsContext) -> Option<NonNull<u8>> {
        let mut data: *mut u8 = core::ptr::null_mut();
        let status = unsafe {
            (self.info)(
                self._library.handle(),
                libc::RTLD_DI_TLS_DATA,
                (&raw mut data).cast(),
            )
        };
        (status == 0).then(|| NonNull::new(data)).flatten()
    }

    #[cfg(target_env = "musl")]
    unsafe fn get(&self, context: &TlsContext) -> Option<NonNull<u8>> {
        // musl installs TLS blocks for existing threads at dlopen and for new threads at creation.
        unsafe { self.get_or_init(context) }.ok()
    }
}
