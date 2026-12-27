use super::run::LoaderRun;
use crate::{
    arch::NativeArch,
    os::{DefaultMmap, Mmap, ThpPolicy},
    relocation::RelocationArch,
    runtime::Domain,
    tls::TlsResolver,
};
use core::marker::PhantomData;

/// Reusable ELF loading configuration: architecture, memory mapper, and user-data type.
///
/// Bind a [`Domain`] with [`Loader::run`] to map files or memory. Relocate dynamic
/// images and objects with [`crate::Relocator`]. Use [`crate::Linker`] to load
/// `DT_NEEDED` dependencies automatically.
///
/// Observers and temporary loading state belong to [`LoaderRun`].
///
/// # Examples
///
/// ```no_run
/// use elf_loader::{AddressSpaceId, Domain, Loader, Relocator};
///
/// let config = Loader::new();
/// let domain = Domain::native(AddressSpaceId::PROCESS);
/// let mut loader = config.run(domain);
/// let raw = loader.load_dynamic("path/to/liba.so").unwrap();
/// // SAFETY: This trusted native library needs no external symbols.
/// let lib = unsafe { Relocator::new().run(raw).relocate() }.unwrap();
/// ```
pub struct Loader<D: Send + Sync + 'static = (), Arch = NativeArch, M = DefaultMmap>
where
    Arch: RelocationArch,
    M: Mmap,
{
    mapper: M,
    thp: Option<ThpPolicy>,
    force_static_tls: bool,
    _marker: PhantomData<fn() -> (D, Arch)>,
}

impl<D, Arch, M> Copy for Loader<D, Arch, M>
where
    D: Send + Sync + 'static,
    Arch: RelocationArch,
    M: Mmap + Copy,
{
}

impl<D, Arch, M> Clone for Loader<D, Arch, M>
where
    D: Send + Sync + 'static,
    Arch: RelocationArch,
    M: Mmap + Clone,
{
    #[inline]
    fn clone(&self) -> Self {
        Self {
            mapper: self.mapper.clone(),
            thp: self.thp,
            force_static_tls: self.force_static_tls,
            _marker: PhantomData,
        }
    }
}

impl Loader<(), NativeArch, DefaultMmap> {
    /// Creates a loader for [`NativeArch`] with the default memory mapper and `()` user data.
    /// Use [`Self::with_arch`] to select another architecture.
    #[inline]
    pub const fn new() -> Self {
        Self {
            mapper: DefaultMmap::new(),
            thp: None,
            force_static_tls: false,
            _marker: PhantomData,
        }
    }
}

impl Default for Loader<(), NativeArch, DefaultMmap> {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl<D, Arch, M> Loader<D, Arch, M>
where
    D: Send + Sync + 'static,
    Arch: RelocationArch,
    M: Mmap,
{
    #[inline]
    pub(crate) const fn mapper(&self) -> &M {
        &self.mapper
    }

    #[inline]
    pub(crate) const fn force_static_tls(&self) -> bool {
        self.force_static_tls
    }

    #[inline]
    pub(super) const fn thp(&self) -> Option<ThpPolicy> {
        self.thp
    }

    /// Starts a loader run in a fixed runtime domain with fresh scratch space.
    /// The mapping backend must target the domain's address space.
    #[inline]
    pub fn run<Tls: TlsResolver<Arch>>(
        &self,
        domain: Domain<Arch, Tls>,
    ) -> LoaderRun<'_, (), D, Tls, Arch, M> {
        LoaderRun {
            loader: self,
            domain,
            observer: (),
            buf: super::ElfBuf::new(),
            search_paths: None,
            #[cfg(feature = "object")]
            object_groups: None,
        }
    }

    /// Initializes each image's user data with `NewD::default()`.
    /// Customize it in a [`LoadObserver`](crate::observer::LoadObserver).
    pub fn with_data<NewD>(self) -> Loader<NewD, Arch, M>
    where
        NewD: Default + Send + Sync + 'static,
    {
        Loader {
            mapper: self.mapper,
            thp: self.thp,
            force_static_tls: self.force_static_tls,
            _marker: PhantomData,
        }
    }

    /// Configures transparent huge pages for mapped or copied ELF images.
    ///
    /// No policy is configured by default. See [`ThpPolicy`] for which file,
    /// copied, and BSS ranges receive advice and when it is applied.
    /// Borrowed mappings are excluded.
    ///
    /// The target size comes from [`Mmap::thp_page_size`]. If unavailable, the
    /// loader skips THP alignment and advice. Otherwise the policy may increase
    /// image alignment while preserving ELF alignment and relative segment layout.
    /// The kernel chooses the actual huge-page size; sparse usage may increase
    /// resident memory.
    ///
    /// Mapping failures, including failure to satisfy increased alignment, are
    /// returned without retrying at a smaller alignment. Advice failures do not
    /// fail a load.
    ///
    /// ```
    /// use elf_loader::{Loader, os::ThpPolicy};
    ///
    /// let loader = Loader::new().with_thp(ThpPolicy::Advise);
    /// ```
    pub const fn with_thp(mut self, policy: ThpPolicy) -> Self {
        self.thp = Some(policy);
        self
    }

    /// Requests static storage for dynamic images with a `PT_TLS` segment.
    /// Static executables and images marked `DF_STATIC_TLS` always request it.
    /// [`DefaultTlsResolver`](crate::tls::DefaultTlsResolver) cannot allocate
    /// new static blocks. Supply a capable resolver via [`Domain::with_tls`].
    pub const fn with_static_tls(mut self, enabled: bool) -> Self {
        self.force_static_tls = enabled;
        self
    }

    /// Returns a new loader with a custom `Mmap` backend.
    /// Segment and section layouts use the backend's [`Mmap::page_size`].
    pub fn with_mmap<NewMmap>(self, mapper: NewMmap) -> Loader<D, Arch, NewMmap>
    where
        NewMmap: Mmap,
    {
        Loader {
            mapper,
            thp: self.thp,
            force_static_tls: self.force_static_tls,
            _marker: PhantomData,
        }
    }

    /// Selects the architecture used to validate ELF headers and apply relocations.
    ///
    /// For non-native execution, provide a matching executor through [`Domain`]
    /// when calling [`Loader::run`].
    pub fn with_arch<NewArch>(self) -> Loader<D, NewArch, M>
    where
        NewArch: RelocationArch,
    {
        Loader {
            mapper: self.mapper,
            thp: self.thp,
            force_static_tls: self.force_static_tls,
            _marker: PhantomData,
        }
    }
}
