#[cfg(feature = "object")]
use crate::object::SectionGroups;
use crate::{
    EhdrError, PhdrError, Result,
    arch::NativeArch,
    elf::{ElfFileType, ElfHeader, ElfPhdr, ElfShdr},
    image::{RawDynamic, RawElf, ScannedElf, ScannedLoadParts, SearchPathPool},
    input::{ElfReader, IntoElfReader, PathBuf},
    logging,
    memory::{VmAddr, VmOffset},
    observer::{AfterLoadEvent, BeforeLoadEvent, LoadHeaders, LoadObserver},
    os::{DefaultMmap, Mmap},
    relocation::RelocationArch,
    runtime::Domain,
    segment::{
        ElfSegments,
        program::{load_segments, parse_segments},
    },
    tls::TlsResolver,
};
use alloc::{boxed::Box, vec::Vec};

use super::{ElfBuf, ImageBuilder, Loader, builder::ImageSource, read_ehdr};

/// Per-run loader state.
///
/// A [`Loader`] owns reusable loading configuration. `LoaderRun` owns the
/// selected runtime domain and scratch buffer for one sequence of loads.
pub struct LoaderRun<
    'a,
    Obs = (),
    D: Send + Sync + 'static = (),
    Tls = (),
    Arch = NativeArch,
    M = DefaultMmap,
> where
    Obs: LoadObserver<D, Arch>,
    Tls: TlsResolver<Arch>,
    Arch: RelocationArch,
    M: Mmap,
{
    pub(crate) loader: &'a Loader<D, Arch, M>,
    pub(crate) domain: Domain<Arch, Tls>,
    pub(crate) observer: Obs,
    pub(super) buf: ElfBuf,
    pub(crate) search_paths: Option<&'a mut SearchPathPool>,
    #[cfg(feature = "object")]
    pub(crate) object_groups: Option<SectionGroups>,
}

impl<'a, Obs, D, Tls, Arch, M> LoaderRun<'a, Obs, D, Tls, Arch, M>
where
    Obs: LoadObserver<D, Arch>,
    D: Send + Sync + 'static,
    Tls: TlsResolver<Arch>,
    Arch: RelocationArch,
    M: Mmap,
{
    /// Replaces the observer used by this loader run.
    #[inline]
    pub fn with_observer<NewObs>(self, observer: NewObs) -> LoaderRun<'a, NewObs, D, Tls, Arch, M>
    where
        NewObs: LoadObserver<D, Arch>,
    {
        LoaderRun {
            loader: self.loader,
            domain: self.domain,
            observer,
            buf: self.buf,
            search_paths: self.search_paths,
            #[cfg(feature = "object")]
            object_groups: self.object_groups,
        }
    }

    /// Uses `pool` to share canonical `DT_RPATH` and `DT_RUNPATH` directories
    /// with modules produced by other loader runs using the same pool.
    #[inline]
    pub fn with_search_path_pool(mut self, pool: &'a mut SearchPathPool) -> Self {
        self.search_paths = Some(pool);
        self
    }
}

impl<'run, Obs, D: Send + Sync + 'static, Tls, Arch, M> LoaderRun<'run, Obs, D, Tls, Arch, M>
where
    Obs: LoadObserver<D, Arch>,
    Tls: TlsResolver<Arch>,
    Arch: RelocationArch,
    M: Mmap,
{
    /// Reads and validates the ELF header against the loader's target architecture.
    /// Use [`Loader::with_arch`] to select a different target.
    pub fn read_ehdr(&self, object: &(impl ElfReader + ?Sized)) -> Result<ElfHeader<Arch::Layout>> {
        read_ehdr::<Arch>(object)
    }

    /// Reads the program header table.
    pub fn read_phdrs<'a>(
        &'a mut self,
        object: &'a impl ElfReader,
        ehdr: &ElfHeader<Arch::Layout>,
    ) -> Result<Option<&'a [ElfPhdr<Arch::Layout>]>> {
        self.buf.prepare_phdrs(ehdr, object)
    }

    /// Reads the section header table.
    pub fn read_shdrs<'a>(
        &'a mut self,
        object: &'a impl ElfReader,
        ehdr: &ElfHeader<Arch::Layout>,
    ) -> Result<Option<&'a [ElfShdr<Arch::Layout>]>> {
        self.buf.prepare_shdrs(ehdr, object)
    }

    /// Scans an executable or dynamic ELF image without mapping its segments.
    ///
    /// Accepts `ET_EXEC` and `ET_DYN` only. The result retains the reader and
    /// headers for [`Self::load_scanned`]. Load observers run during mapping.
    pub fn scan<I>(&mut self, input: I) -> Result<ScannedElf<Arch>>
    where
        I: IntoElfReader,
        I::Reader: 'static,
    {
        let object = input.into_reader()?;
        let ehdr = self.read_ehdr(&object)?;
        logging::debug!("Scanning ELF metadata: {}", object.path());

        ehdr.check_file_type(&[ElfFileType::EXEC, ElfFileType::DYN])?;
        let phdrs = self.buf.prepare_phdrs(&ehdr, &object)?.unwrap_or_default();
        let phdrs = Box::from(phdrs);
        let mapping = ScannedLoadParts {
            ehdr,
            phdrs,
            reader: Box::new(object),
        };

        ScannedElf::from_mapping(mapping, self.search_paths.as_deref_mut())
    }
}

impl<'run, Obs, D, Tls, Arch, M> LoaderRun<'run, Obs, D, Tls, Arch, M>
where
    Obs: LoadObserver<D, Arch>,
    D: Default + Send + Sync + 'static,
    Tls: TlsResolver<Arch>,
    Arch: RelocationArch,
    M: Mmap,
{
    /// Maps an ELF image. Both `ET_EXEC` and `ET_DYN` yield [`RawElf::Dynamic`] when
    /// they contain `PT_DYNAMIC`, and [`RawElf::Static`] otherwise. With the
    /// `object` feature, `ET_REL` files yield `RawElf::Object`.
    ///
    /// # Errors
    /// Rejects incompatible headers and unsupported file types, including
    /// `ET_REL` without `object`. Input, mapping, TLS and observer errors propagate.
    pub fn load<I>(&mut self, input: I) -> Result<RawElf<D, Arch, M::Region, Tls>>
    where
        I: IntoElfReader,
    {
        let object = input.into_reader()?;
        let ehdr = self.read_ehdr(&object)?;

        match ehdr.file_type() {
            ElfFileType::REL => {
                #[cfg(feature = "object")]
                {
                    Ok(RawElf::Object(self.load_object_from_ehdr(object, ehdr)?))
                }
                #[cfg(not(feature = "object"))]
                {
                    let _ = object;
                    Err(EhdrError::ObjectDisabled.into())
                }
            }
            ElfFileType::EXEC | ElfFileType::DYN => {
                let phdrs = self.buf.prepare_phdrs(&ehdr, &object)?.unwrap_or_default();
                let builder = Self::prepare_image(
                    self.loader,
                    self.domain.clone(),
                    &mut self.observer,
                    &object,
                    ehdr,
                    phdrs,
                    false,
                )?;
                Self::finish_image(
                    builder,
                    phdrs,
                    &mut self.observer,
                    self.search_paths.as_deref_mut(),
                )
            }
            other => Err(EhdrError::UnexpectedFileType {
                expected: &[ElfFileType::EXEC, ElfFileType::DYN],
                found: other,
            }
            .into()),
        }
    }

    /// Maps an `ET_DYN` or `ET_EXEC` image containing a `PT_DYNAMIC` segment.
    /// Pass the raw image to [`crate::Relocator::run`] to relocate it.
    pub fn load_dynamic<I>(&mut self, input: I) -> Result<RawDynamic<D, Arch, M::Region, Tls>>
    where
        I: IntoElfReader,
    {
        let object = input.into_reader()?;
        let ehdr = self.read_ehdr(&object)?;
        self.load_dynamic_with_ehdr(object, ehdr)
    }

    /// Reuses a header already validated for this architecture.
    pub(crate) fn load_dynamic_with_ehdr(
        &mut self,
        object: impl ElfReader,
        ehdr: ElfHeader<Arch::Layout>,
    ) -> Result<RawDynamic<D, Arch, M::Region, Tls>> {
        logging::debug!("Loading dynamic image: {}", object.path());

        ehdr.check_file_type(&[ElfFileType::EXEC, ElfFileType::DYN])?;
        let phdrs = self.buf.prepare_phdrs(&ehdr, &object)?.unwrap_or_default();
        let builder = Self::prepare_image(
            self.loader,
            self.domain.clone(),
            &mut self.observer,
            &object,
            ehdr,
            phdrs,
            true,
        )?;
        Self::finish_dynamic_load(
            builder,
            phdrs,
            &mut self.observer,
            self.search_paths.as_deref_mut(),
            "Loaded dynamic image",
        )
    }

    /// Builds the shared mapped-image state after headers have been read.
    /// Keep the observer before dynamic validation and segment allocation.
    fn prepare_image(
        loader: &Loader<D, Arch, M>,
        domain: Domain<Arch, Tls>,
        observer: &mut Obs,
        object: &impl ElfReader,
        ehdr: ElfHeader<Arch::Layout>,
        phdrs: &[ElfPhdr<Arch::Layout>],
        require_dynamic: bool,
    ) -> Result<ImageBuilder<Tls, D, Arch, M::Region>> {
        let mut user_data = D::default();
        let event =
            BeforeLoadEvent::new(object, &ehdr, LoadHeaders::Program(phdrs), &mut user_data);
        observer.on_before_load(event)?;
        if require_dynamic && !crate::elf::has_dynamic_phdr(phdrs) {
            return Err(PhdrError::MissingDynamicSection.into());
        }

        let page_size = loader.mapper().page_size().bytes();
        let segments = load_segments(
            phdrs,
            ehdr.is_dylib(),
            loader.mapper(),
            object,
            page_size,
            loader.thp(),
        )?;
        ImageBuilder::new(
            segments,
            ImageSource::Reader {
                reader: object,
                ehdr,
            },
            phdrs,
            loader.force_static_tls(),
            page_size,
            user_data,
            domain,
        )
    }

    fn finish_image(
        builder: ImageBuilder<Tls, D, Arch, M::Region>,
        phdrs: &[ElfPhdr<Arch::Layout>],
        observer: &mut Obs,
        search_paths: Option<&mut SearchPathPool>,
    ) -> Result<RawElf<D, Arch, M::Region, Tls>> {
        if builder.dynamic.is_some() {
            Self::finish_dynamic_load(
                builder,
                phdrs,
                observer,
                search_paths,
                "Loaded dynamic image",
            )
            .map(RawElf::Dynamic)
        } else {
            let mut image = builder.build_static_exec(phdrs)?;
            observer.on_after_load(AfterLoadEvent::Static(&mut image))?;
            Ok(RawElf::Static(image))
        }
    }

    fn finish_dynamic_load(
        builder: ImageBuilder<Tls, D, Arch, M::Region>,
        phdrs: &[ElfPhdr<Arch::Layout>],
        observer: &mut Obs,
        search_paths: Option<&mut SearchPathPool>,
        operation: &str,
    ) -> Result<RawDynamic<D, Arch, M::Region, Tls>> {
        let mut image = builder.build_dynamic(phdrs, search_paths)?;
        observer.on_after_load(AfterLoadEvent::Dynamic(&mut image))?;
        logging::info!(
            "{}: {} ({})",
            operation,
            image.name().escape_ascii(),
            image.segments()
        );
        Ok(image)
    }

    /// Maps a scanned dynamic or static image using its saved headers and reader.
    /// User data is initialized as for ordinary loads.
    pub fn load_scanned(
        &mut self,
        scanned: ScannedElf<Arch>,
    ) -> Result<RawElf<D, Arch, M::Region, Tls>> {
        let ScannedLoadParts {
            ehdr,
            phdrs,
            reader,
        } = scanned.into_load_parts();

        logging::debug!("Loading scanned image: {}", reader.path());

        let builder = Self::prepare_image(
            self.loader,
            self.domain.clone(),
            &mut self.observer,
            &reader,
            ehdr,
            &phdrs,
            false,
        )?;
        Self::finish_image(
            builder,
            &phdrs,
            &mut self.observer,
            self.search_paths.as_deref_mut(),
        )
    }

    /// Wraps an already mapped dynamic image for relocation, such as a kernel-loaded executable.
    /// Only the after-load hook runs because the mapping already exists.
    ///
    /// `load_bias` translates ELF virtual addresses to runtime addresses; it is
    /// usually zero for fixed `ET_EXEC` images. Pass the already relocated
    /// runtime address (such as `AT_ENTRY`) in `entry`, or `None` for no entry point.
    ///
    /// # Safety
    /// `phdrs` must describe a valid image with each `PT_LOAD` range mapped at
    /// `load_bias + p_vaddr`. Keep the mappings valid through their last use,
    /// including finalization. Metadata must be readable and relocation targets writable.
    pub unsafe fn load_mapped_dynamic(
        &mut self,
        path: impl Into<PathBuf>,
        load_bias: VmAddr,
        phdrs: impl Into<Vec<ElfPhdr<Arch::Layout>>>,
        entry: Option<VmAddr>,
    ) -> Result<RawDynamic<D, Arch, M::Region, Tls>> {
        let path = path.into();
        let phdrs = phdrs.into();
        let page_size = self.loader.mapper().page_size().bytes();
        let layout = parse_segments(&phdrs, true, page_size, None)?;
        let min_vaddr = VmOffset::new(layout.offset);
        let mapped_addr = load_bias + min_vaddr;
        let segments = ElfSegments::new(
            unsafe { self.loader.mapper().alias_space(mapped_addr, layout.len)? },
            load_bias,
        );
        let builder = ImageBuilder::new(
            segments,
            ImageSource::Mapped { path, entry },
            &phdrs,
            self.loader.force_static_tls(),
            page_size,
            D::default(),
            self.domain.clone(),
        )?;
        Self::finish_dynamic_load(
            builder,
            &phdrs,
            &mut self.observer,
            self.search_paths.as_deref_mut(),
            "Borrowed dynamic image",
        )
    }
}
