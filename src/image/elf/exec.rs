//! Static ELF images without a dynamic segment.

use crate::{
    Result,
    arch::NativeArch,
    elf::ElfPhdr,
    input::{Path, PathBuf},
    loader::ImageBuilder,
    memory::{HostRegion, RegionAccess, VmAddr, VmOffset},
    relocation::RelocationArch,
    runtime::Domain,
    segment::ElfSegments,
    sync::Arc,
    tls::{ImageTlsState, TlsModule, TlsRequest, TlsResolver},
};
use alloc::vec::Vec;
use core::fmt::Debug;

/// A mapped static executable.
///
/// Static executables do not have `PT_DYNAMIC`, so they are ready to run after
/// mapping and any static TLS setup performed by the loader.
pub struct StaticExec<
    D,
    Arch: RelocationArch = NativeArch,
    R: RegionAccess = HostRegion,
    Tls: TlsResolver<Arch> = (),
> {
    inner: Arc<StaticExecInner<D, Arch, R, Tls>>,
}

// Keep this impl manual so cloning a static executable handle does not require D, Arch, or R to be Clone.
impl<D: Send + Sync + 'static, Arch: RelocationArch, R: RegionAccess, Tls: TlsResolver<Arch>> Clone
    for StaticExec<D, Arch, R, Tls>
{
    #[inline]
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl<D: Send + Sync + 'static, Arch: RelocationArch, R: RegionAccess, Tls: TlsResolver<Arch>> Debug
    for StaticExec<D, Arch, R, Tls>
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StaticExec")
            .field("path", &self.inner.path)
            .finish()
    }
}

impl<D: Send + Sync + 'static, Arch: RelocationArch, R: RegionAccess, Tls: TlsResolver<Arch>>
    StaticExec<D, Arch, R, Tls>
{
    /// Returns the source path or caller-provided path identifier.
    pub fn path(&self) -> &Path {
        self.inner.path.as_path()
    }

    /// Returns the final path component.
    pub fn name(&self) -> &[u8] {
        self.path().file_name()
    }

    /// Returns the executable entry point address.
    pub fn entry(&self) -> usize {
        self.inner.entry.get()
    }

    /// Returns the interpreter path recorded in `PT_INTERP`, when present.
    pub fn interp(&self) -> Option<&[u8]> {
        self.inner.interp
    }

    pub(crate) fn domain(&self) -> &Domain<Arch, Tls> {
        &self.inner.domain
    }

    /// Returns TLS metadata when this image owns a TLS block.
    pub fn tls(&self) -> Option<&TlsModule> {
        self.inner.tls.module()
    }

    /// Returns user data associated with the image.
    pub fn user_data(&self) -> &D {
        &self.inner.user_data
    }

    /// Returns program headers when they were retained by the loader.
    pub fn phdrs(&self) -> Option<&[ElfPhdr<Arch::Layout>]> {
        self.inner.phdrs.as_deref()
    }

    /// Returns the runtime base address.
    pub fn base(&self) -> VmAddr {
        self.inner.segments.base()
    }

    /// Returns the mapped segments owned by this executable.
    pub fn segments(&self) -> &ElfSegments<R> {
        &self.inner.segments
    }
}

struct StaticExecInner<
    D,
    Arch: RelocationArch = NativeArch,
    R: RegionAccess = HostRegion,
    Tls: TlsResolver<Arch> = (),
> {
    // Descriptor state is cleared before unregistering in Drop.
    tls: ImageTlsState,
    domain: Domain<Arch, Tls>,

    /// Loader source path or caller-provided source identifier.
    path: PathBuf,
    interp: Option<&'static [u8]>,

    /// Entry point of the executable
    entry: VmAddr,

    /// User-defined data
    user_data: D,

    /// Memory segments
    segments: ElfSegments<R>,

    /// Program headers
    phdrs: Option<Vec<ElfPhdr<Arch::Layout>>>,
}

impl<D, Arch: RelocationArch, R: RegionAccess, Tls: TlsResolver<Arch>> Drop
    for StaticExecInner<D, Arch, R, Tls>
{
    fn drop(&mut self) {
        self.tls.release();
    }
}

impl<Tls, D: Send + Sync + 'static, Arch: RelocationArch, R: RegionAccess>
    ImageBuilder<Tls, D, Arch, R>
where
    Tls: TlsResolver<Arch>,
{
    pub(crate) fn build_static_exec(
        mut self,
        phdrs: &[ElfPhdr<Arch::Layout>],
    ) -> Result<StaticExec<D, Arch, R, Tls>> {
        self.parse_phdrs(phdrs)?;

        let entry = self.entry;
        let tls = if let Some(info) = &self.tls_info {
            let image = self
                .segments
                .read_view::<u8>(VmOffset::new(info.vaddr), info.filesz)?;
            // Static executables always use static TLS if PT_TLS is present.
            let module = self
                .domain
                .tls_resolver()
                .register(*info, TlsRequest::Static(None))?;
            ImageTlsState::owned(module, image)
        } else {
            ImageTlsState::empty()
        };

        let inner = StaticExecInner {
            tls,
            domain: self.domain,
            entry,
            path: self.path,
            interp: self.interp,
            user_data: self.user_data,
            segments: self.segments,
            phdrs: if phdrs.is_empty() {
                None
            } else {
                Some(phdrs.to_vec())
            },
        };
        let inner = Arc::new(inner);

        if let Some(module) = inner.tls.module() {
            inner
                .domain
                .tls_resolver()
                .publish(inner.tls.template()?, module.mod_id())?;
        }

        Ok(StaticExec { inner })
    }
}
