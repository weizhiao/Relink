use super::{
    ObjectSections,
    layout::{SectionGroups, SectionSegments},
};
use crate::{
    Result, ShdrError,
    elf::{ElfFileType, ElfHeader, ElfRelEntry, ElfSectionId, ElfSectionType, SectionTable},
    image::RawObject,
    input::{ElfReader, IntoElfReader, ModulePath, PathBuf},
    loader::LoaderRun,
    logging,
    observer::{AfterLoadEvent, BeforeLoadEvent, LoadHeaders, LoadObserver},
    os::Mmap,
    relocation::RelocationArch,
    tls::TlsResolver,
};

impl<Obs, D, Tls, Arch, M> LoaderRun<'_, Obs, D, Tls, Arch, M>
where
    Obs: LoadObserver<D, Arch>,
    D: Send + Sync + 'static,
    Tls: TlsResolver<Arch>,
    Arch: RelocationArch,
    M: Mmap,
{
    /// Sets object section layout groups for this loader run.
    pub fn with_object_section_groups(mut self, groups: SectionGroups) -> Self {
        self.object_groups = Some(groups);
        self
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
    /// Loads a relocatable object file into memory and prepares it for relocation.
    ///
    /// # Examples
    /// ```no_run
    /// use elf_loader::{Loader, input::ElfBinary};
    ///
    /// let config = Loader::new();
    /// use elf_loader::{AddressSpaceId, Domain};
    /// let domain = Domain::native(AddressSpaceId::PROCESS);
    /// let mut loader = config.run(domain);
    /// let bytes = &[]; // Relocatable ELF bytes
    /// let rel = loader.load_object(ElfBinary::new("liba.o", bytes)).unwrap();
    /// ```
    pub fn load_object<I>(&mut self, input: I) -> Result<RawObject<D, Arch, M::Region, Tls>>
    where
        I: IntoElfReader,
    {
        let object = input.into_reader()?;
        logging::debug!("Loading object: {}", object.path());

        let ehdr = self.read_ehdr(&object)?;
        ehdr.check_file_type(&[ElfFileType::REL])?;
        self.load_object_from_ehdr(object, ehdr)
    }

    pub(crate) fn load_object_from_ehdr(
        &mut self,
        object: impl ElfReader,
        ehdr: ElfHeader<Arch::Layout>,
    ) -> Result<RawObject<D, Arch, M::Region, Tls>> {
        let table = SectionTable::read(&object, &ehdr)?.ok_or(ShdrError::MissingSectionHeaders)?;
        let symtab_id = validate_object_shdrs::<Arch>(&table, object.len())?;
        let mut sections = ObjectSections::new(table);
        let mut user_data = D::default();
        let path = ModulePath::try_from(PathBuf::from(object.path()))
            .map_err(|_| crate::IoError::NullByteInPath)?;
        let source_id = object.source_id();
        let page_size = self.loader.mapper().page_size().bytes();
        let object_groups = self.object_groups.get_or_insert_with(Default::default);
        let observer = &mut self.observer;
        let mapper = self.loader.mapper();
        observer.on_before_load(BeforeLoadEvent::new(
            &object,
            &ehdr,
            LoadHeaders::Object(&sections),
            &mut user_data,
        ))?;
        let layout = SectionSegments::load::<Arch, D, _, _>(
            &mut sections,
            &object,
            page_size,
            object_groups,
            observer,
            mapper,
        )?;
        let mut raw = RawObject::new(
            path,
            source_id,
            sections,
            symtab_id,
            layout,
            user_data,
            self.domain.clone(),
        )?;
        observer.on_after_load(AfterLoadEvent::Object(&mut raw))?;
        let base = raw.segments().base();

        logging::info!("Loaded object: {} at {}", raw.name().escape_ascii(), base);

        Ok(raw)
    }
}

fn validate_object_shdrs<Arch: RelocationArch>(
    table: &SectionTable<Arch::Layout>,
    object_len: usize,
) -> Result<ElfSectionId> {
    if !table.has_name_table() {
        return Err(ShdrError::malformed("section name string table is empty").into());
    }

    let mut symtab = None;
    for section in table.iter() {
        let shdr = section.header();
        let kind = shdr.section_type();
        match kind {
            ElfSectionType::SYMTAB => {
                symtab.get_or_insert(section.id());
            }
            ElfSectionType::REL | ElfSectionType::RELA => {
                if kind != Arch::Relocation::SECTION_TYPE {
                    return Err(ShdrError::malformed(
                        "relocation section type does not match target architecture",
                    )
                    .into());
                }
                // Check against the original table before appending GOT and PLT sections.
                if shdr.sh_info() as usize >= table.headers().len() {
                    return Err(
                        ShdrError::malformed("relocation target section is out of range").into(),
                    );
                }
            }
            _ => {}
        }

        if shdr.sh_size() == 0 || kind == ElfSectionType::NOBITS {
            continue;
        }
        let end = shdr
            .sh_offset()
            .checked_add(shdr.sh_size())
            .ok_or_else(|| ShdrError::malformed("section content range overflows"))?;
        if end > object_len {
            return Err(ShdrError::malformed("section content exceeds object length").into());
        }
    }

    symtab.ok_or_else(|| ShdrError::MissingSymbolTable.into())
}
