use super::{ObjectSections, RelocationSlots};
use crate::{
    MmapError, Result, ShdrError,
    elf::{
        ElfLayout, ElfSectionFlags, ElfSectionId, ElfSectionType, ElfShdr, ElfWord, SectionTable,
    },
    entity::{EntityRef, PrimaryMap},
    input::ElfReader,
    memory::{ImageMemory, RegionAccess, VmAddr, VmOffset, roundup},
    observer::LoadObserver,
    os::{Mmap, ProtFlags, SpaceInit, SpaceLayout},
    relocation::RelocationArch,
    segment::{
        CopyRegion, ElfSegment, ElfSegments, MemoryProtection, SegmentContent, populate_segments,
        protect_segments,
    },
};
use alloc::vec::Vec;
use core::ptr::NonNull;

/// Convert section flags to memory protection flags
pub(crate) fn section_prot(sh_flags: ElfSectionFlags) -> ProtFlags {
    let mut prot = ProtFlags::PROT_READ;
    if sh_flags.contains(ElfSectionFlags::WRITE) {
        prot |= ProtFlags::PROT_WRITE;
    }
    if sh_flags.contains(ElfSectionFlags::EXECINSTR) {
        prot |= ProtFlags::PROT_EXEC;
    }
    prot
}

/// Mappings and protection changes needed only until constructors finish.
pub(crate) struct ObjectInit<R: RegionAccess> {
    pub(crate) segments: Option<ElfSegments<R>>,
    pub(crate) protections: SectionSegments,
}

impl<R: RegionAccess> ObjectInit<R> {
    pub(crate) fn memory<'a>(&'a self, core: &'a ElfSegments<R>) -> ObjectSegmentView<'a, R> {
        ObjectSegmentView::new(core, self.segments.as_ref())
    }
}

/// Manages segments created from ELF section headers
pub(crate) struct SectionSegments {
    core: SectionSegmentSet,
    init: SectionSegmentSet,
}

pub(crate) struct ObjectLayout<L: ElfLayout, R: RegionAccess> {
    pub(crate) sections: ObjectSections<L>,
    pub(crate) protections: SectionSegments,
    pub(crate) segments: ObjectSegments<R>,
    pub(crate) slots: RelocationSlots,
}

pub(crate) struct ObjectSegments<R: RegionAccess> {
    core: ElfSegments<R>,
    init: Option<ElfSegments<R>>,
}

impl<R: RegionAccess> ObjectSegments<R> {
    #[inline]
    pub(crate) fn view(&self) -> ObjectSegmentView<'_, R> {
        ObjectSegmentView::new(&self.core, self.init.as_ref())
    }

    #[inline]
    pub(crate) fn base_for(&self, lifetime: SectionLifetime) -> VmAddr {
        match lifetime {
            SectionLifetime::Core => self.core.base(),
            SectionLifetime::Init => self.init.as_ref().unwrap_or(&self.core).base(),
        }
    }

    #[inline]
    pub(crate) fn into_parts(self) -> (ElfSegments<R>, Option<ElfSegments<R>>) {
        (self.core, self.init)
    }
}

/// Borrowed view over core and init-only object mappings.
pub struct ObjectSegmentView<'segments, R: RegionAccess> {
    core: &'segments ElfSegments<R>,
    init: Option<&'segments ElfSegments<R>>,
}

// Keep these impls manual so copying the borrowed view does not require R: Clone or R: Copy.
impl<R: RegionAccess> Clone for ObjectSegmentView<'_, R> {
    #[inline]
    fn clone(&self) -> Self {
        *self
    }
}

impl<R: RegionAccess> Copy for ObjectSegmentView<'_, R> {}

impl<'segments, R: RegionAccess> ObjectSegmentView<'segments, R> {
    #[inline]
    pub(crate) const fn new(
        core: &'segments ElfSegments<R>,
        init: Option<&'segments ElfSegments<R>>,
    ) -> Self {
        Self { core, init }
    }

    /// Returns the persistent core segment mapping for the object.
    #[inline]
    pub const fn core(&self) -> &'segments dyn ImageMemory {
        self.core
    }

    /// Returns the optional init-only segment mapping for the object.
    #[inline]
    pub const fn init(&self) -> Option<&'segments dyn ImageMemory> {
        match self.init {
            Some(init) => Some(init),
            None => None,
        }
    }

    #[inline]
    fn segment_for_addr(&self, addr: VmAddr) -> Result<&'segments ElfSegments<R>> {
        if self.core.contains_addr(addr) {
            return Ok(self.core);
        }
        if let Some(init) = self.init
            && init.contains_addr(addr)
        {
            return Ok(init);
        }
        Err(MmapError::InvalidRange.into())
    }
}

impl<R: RegionAccess> ImageMemory for ObjectSegmentView<'_, R> {
    #[inline]
    fn base(&self) -> VmAddr {
        self.core.base()
    }

    fn visit_ranges(&self, visit: &mut dyn FnMut(core::ops::Range<VmAddr>)) {
        self.core.visit_ranges(visit);
        if let Some(init) = self.init {
            init.visit_ranges(visit);
        }
    }

    #[inline]
    fn host_ptr_range(&self, addr: VmAddr, len: usize) -> Option<NonNull<u8>> {
        if self.core.contains_range(addr, len) {
            return self.core.host_ptr_range(addr, len);
        }
        if let Some(init) = self.init
            && init.contains_range(addr, len)
        {
            return init.host_ptr_range(addr, len);
        }
        None
    }

    #[inline]
    fn code_ptr(&self, addr: VmAddr) -> Option<NonNull<u8>> {
        self.segment_for_addr(addr).ok()?.code_ptr(addr)
    }

    #[inline]
    unsafe fn read_bytes(&self, addr: VmAddr, dst: &mut [u8]) -> Result<()> {
        unsafe { self.segment_for_addr(addr)?.read_bytes(addr, dst) }
    }

    #[inline]
    unsafe fn write_bytes(&self, addr: VmAddr, src: &[u8]) -> Result<()> {
        unsafe { self.segment_for_addr(addr)?.write_bytes(addr, src) }
    }
}

/// Handle to a bucket used to place object sections during layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SectionGroup(usize);

impl SectionGroup {
    /// Returns the raw group identifier.
    #[inline]
    pub const fn index(self) -> usize {
        self.0
    }
}

impl EntityRef for SectionGroup {
    #[inline]
    fn new(index: usize) -> Self {
        Self(index)
    }

    #[inline]
    fn index(self) -> usize {
        self.0
    }
}

const READ_SECTION_GROUP: SectionGroup = SectionGroup(0);
const WRITE_SECTION_GROUP: SectionGroup = SectionGroup(1);
const EXEC_SECTION_GROUP: SectionGroup = SectionGroup(2);
const WRITE_EXEC_SECTION_GROUP: SectionGroup = SectionGroup(3);
/// Loader-managed init-only group used for non-allocated staging metadata.
const STAGING_SECTION_GROUP: SectionGroup = SectionGroup(4);

/// Lifetime class for sections placed in a runtime layout group.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SectionLifetime {
    /// Section memory is retained for the object lifetime.
    Core,
    /// Section memory may be released after initialization completes.
    Init,
}

#[derive(Clone, Copy)]
struct SectionGroupDef {
    init_prot: ProtFlags,
    final_prot: ProtFlags,
    order: usize,
    lifetime: SectionLifetime,
}

/// Configurable section layout groups used while loading relocatable objects.
#[derive(Clone)]
pub struct SectionGroups {
    defs: PrimaryMap<SectionGroup, SectionGroupDef>,
}

impl Default for SectionGroups {
    #[inline]
    fn default() -> Self {
        let mut groups = Self {
            defs: PrimaryMap::default(),
        };
        let read = ProtFlags::PROT_READ;
        let write = read | ProtFlags::PROT_WRITE;
        let exec = read | ProtFlags::PROT_EXEC;
        for (expected, prot, order, lifetime) in [
            (READ_SECTION_GROUP, read, 0, SectionLifetime::Core),
            (WRITE_SECTION_GROUP, write, 1, SectionLifetime::Core),
            (EXEC_SECTION_GROUP, exec, 2, SectionLifetime::Core),
            (
                WRITE_EXEC_SECTION_GROUP,
                write | exec,
                3,
                SectionLifetime::Core,
            ),
            (
                STAGING_SECTION_GROUP,
                write,
                usize::MAX,
                SectionLifetime::Init,
            ),
        ] {
            let group = groups.define(prot, prot, order, lifetime);
            debug_assert_eq!(group, expected);
        }
        groups
    }
}

impl SectionGroups {
    /// Defines one object section layout group and returns its handle.
    #[inline]
    pub fn define(
        &mut self,
        init_prot: ProtFlags,
        final_prot: ProtFlags,
        order: usize,
        lifetime: SectionLifetime,
    ) -> SectionGroup {
        self.defs.push(SectionGroupDef {
            init_prot,
            final_prot,
            order,
            lifetime,
        })
    }
}

/// Placement of one relocatable-object section chosen by [`LoadObserver::section_placement`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum SectionPlacement {
    /// Group allocated sections by permissions and stage other sections until initialization.
    #[default]
    Default,
    /// Use a group defined in the [`SectionGroups`] for this loader run.
    Place(SectionGroup),
    /// Omit the section and its exports. Relocations that still need its definitions fail.
    Skip,
}

fn default_section_group(flags: ElfSectionFlags) -> SectionGroup {
    if !flags.contains(ElfSectionFlags::ALLOC) {
        return STAGING_SECTION_GROUP;
    }
    let prot = section_prot(flags);
    let index = usize::from(prot.contains(ProtFlags::PROT_WRITE))
        | (usize::from(prot.contains(ProtFlags::PROT_EXEC)) << 1);
    [
        READ_SECTION_GROUP,
        WRITE_SECTION_GROUP,
        EXEC_SECTION_GROUP,
        WRITE_EXEC_SECTION_GROUP,
    ][index]
}

struct SectionSegment {
    segment: ElfSegment,
    final_prot: ProtFlags,
}

#[derive(Default)]
struct SectionSegmentSet {
    segments: Vec<SectionSegment>,
    total_size: usize,
}

impl SectionSegmentSet {
    #[inline]
    fn is_empty(&self) -> bool {
        self.total_size == 0
    }

    #[inline]
    fn push(&mut self, segment: ElfSegment, final_prot: ProtFlags) {
        self.segments.push(SectionSegment {
            segment,
            final_prot,
        });
    }

    fn mprotect_final<R>(&self, segments: &ElfSegments<R>) -> Result<()>
    where
        R: RegionAccess,
    {
        for SectionSegment {
            segment,
            final_prot,
        } in &self.segments
        {
            if segment.prot.bits() == final_prot.bits() {
                continue;
            }
            MemoryProtection::new(
                segments.base() + segment.offset,
                segment.len,
                segment.page_size,
                *final_prot,
            )
            .apply(segments)?;
        }
        Ok(())
    }
    fn create_space<M>(&self, mapper: &M) -> Result<ElfSegments<M::Region>>
    where
        M: Mmap + ?Sized,
    {
        let len = self.total_size;
        if len == 0 {
            return Err(ShdrError::malformed("section mapping range is empty").into());
        }
        let align = self
            .segments
            .iter()
            .map(|entry| entry.segment.page_size)
            .fold(mapper.page_size().bytes(), usize::max);
        let region = unsafe {
            mapper.create_space(
                SpaceLayout {
                    addr: None,
                    len,
                    align,
                    offset: 0,
                },
                ProtFlags::PROT_READ | ProtFlags::PROT_WRITE,
                SpaceInit::Zeroed,
            )
        }?;
        let base = region.addr();
        Ok(ElfSegments::new(region, base))
    }

    fn load_segments<M: Mmap + ?Sized>(
        &self,
        mapper: &M,
        object: &impl ElfReader,
    ) -> Result<ElfSegments<M::Region>> {
        let space = self.create_space(mapper)?;
        populate_segments(
            mapper,
            object,
            &space,
            self.segments.iter().map(|entry| &entry.segment),
            None,
        )?;
        Ok(space)
    }
}

impl SectionSegments {
    pub(crate) fn load<Arch: RelocationArch, D, Obs, M>(
        mut table: SectionTable<Arch::Layout>,
        object: &impl ElfReader,
        page_size: usize,
        groups: &SectionGroups,
        observer: &mut Obs,
        mapper: &M,
    ) -> Result<ObjectLayout<Arch::Layout, M::Region>>
    where
        D: Send + Sync + 'static,
        Obs: LoadObserver<D, Arch>,
        M: Mmap + ?Sized,
    {
        let mut slots = RelocationSlots::reserve::<Arch>(table.headers(), object)?;
        let (got, plt) = slots.create_sections::<Arch>(&mut table)?;
        // Index by group until all sections have been assigned, then sort for mapping.
        let mut units: Vec<_> = groups
            .defs
            .iter()
            .map(|(_, def)| SectionUnit::new(*def))
            .collect();
        let mut lifetimes = Vec::with_capacity(table.headers().len());
        for section in table.iter() {
            let shdr = section.header();
            let group = match observer.section_placement(section)? {
                SectionPlacement::Default => default_section_group(shdr.flags()),
                SectionPlacement::Place(group) => group,
                SectionPlacement::Skip => {
                    lifetimes.push(None);
                    continue;
                }
            };
            let unit = units
                .get_mut(group.index())
                .ok_or_else(|| ShdrError::malformed("section layout group is not defined"))?;
            lifetimes.push(Some(unit.def.lifetime));
            unit.add_section(section.id(), shdr.section_type());
        }
        units.sort_by_key(|unit| (unit.def.order, unit.def.lifetime == SectionLifetime::Init));
        let mut core = SectionSegmentSet::default();
        let mut init = SectionSegmentSet::default();
        let headers = table.headers_mut();
        for unit in units {
            let segment_set = match unit.def.lifetime {
                SectionLifetime::Core => &mut core,
                SectionLifetime::Init => &mut init,
            };
            if let Some(segment) =
                unit.create_segment(headers, &mut segment_set.total_size, page_size)
            {
                segment_set.push(segment, unit.def.final_prot);
            }
        }

        let protections = Self { core, init };
        let segments = protections.load_segments(mapper, object)?;
        Self::rebase_loaded_sections(headers, &lifetimes, &segments)?;
        let sections = ObjectSections {
            table,
            lifetimes: lifetimes.into_boxed_slice(),
        };
        slots.bind_sections(&sections, got, plt);
        Ok(ObjectLayout {
            sections,
            protections,
            segments,
            slots,
        })
    }

    fn load_segments<M>(
        &self,
        mapper: &M,
        object: &impl ElfReader,
    ) -> Result<ObjectSegments<M::Region>>
    where
        M: Mmap + ?Sized,
    {
        let core = self.core.load_segments(mapper, object)?;
        let init = if self.init.is_empty() {
            None
        } else {
            Some(self.init.load_segments(mapper, object)?)
        };
        Ok(ObjectSegments { core, init })
    }

    pub(crate) fn mprotect<R>(&self, segments: &ObjectSegmentView<'_, R>) -> Result<()>
    where
        R: RegionAccess,
    {
        protect_segments(
            segments.core,
            self.core.segments.iter().map(|entry| &entry.segment),
        )?;
        if let Some(init) = segments.init {
            protect_segments(init, self.init.segments.iter().map(|entry| &entry.segment))?;
        }
        Ok(())
    }

    pub(crate) fn mprotect_final<R>(&self, segments: &ObjectSegmentView<'_, R>) -> Result<()>
    where
        R: RegionAccess,
    {
        self.core.mprotect_final(segments.core)?;
        if let Some(init) = segments.init {
            self.init.mprotect_final(init)?;
        }
        Ok(())
    }

    fn rebase_loaded_sections<L: ElfLayout, R>(
        shdrs: &mut [ElfShdr<L>],
        lifetimes: &[Option<SectionLifetime>],
        segments: &ObjectSegments<R>,
    ) -> Result<()>
    where
        R: RegionAccess,
    {
        debug_assert_eq!(shdrs.len(), lifetimes.len());
        for (shdr, lifetime) in shdrs.iter_mut().zip(lifetimes) {
            let Some(lifetime) = lifetime else { continue };
            let base = segments.base_for(*lifetime);
            let address = (base + VmOffset::new(shdr.sh_addr())).get();
            let last = address
                .checked_add(shdr.sh_size().saturating_sub(1))
                .ok_or(MmapError::InvalidRange)?;
            if L::Word::from_usize(last).to_usize() != last {
                return Err(MmapError::InvalidRange.into());
            }
            shdr.set_sh_addr(address);
        }

        Ok(())
    }
}

struct SectionUnit {
    def: SectionGroupDef,
    content_sections: Vec<ElfSectionId>,
    zero_sections: Vec<ElfSectionId>,
}

impl SectionUnit {
    fn new(def: SectionGroupDef) -> Self {
        Self {
            def,
            content_sections: Vec::new(),
            zero_sections: Vec::new(),
        }
    }

    fn add_section(&mut self, id: ElfSectionId, section_type: ElfSectionType) {
        if section_type == ElfSectionType::NOBITS {
            self.zero_sections.push(id);
        } else {
            self.content_sections.push(id);
        }
    }

    fn create_segment<L: ElfLayout>(
        &self,
        headers: &mut [ElfShdr<L>],
        base_offset: &mut usize,
        page_size: usize,
    ) -> Option<ElfSegment> {
        let segment_start = *base_offset;

        let mut current_offset = segment_start;
        let mut copy_regions = Vec::new();
        for id in &self.content_sections {
            let shdr = &mut headers[id.index()];
            if shdr.sh_size() == 0 {
                continue;
            }
            current_offset = roundup(current_offset, shdr.sh_addralign());
            shdr.set_sh_addr(current_offset);
            copy_regions.push(CopyRegion {
                len: shdr.sh_size(),
                file_offset: shdr.sh_offset(),
                segment_offset: current_offset - segment_start,
            });
            current_offset += shdr.sh_size();
        }

        for id in &self.zero_sections {
            let shdr = &mut headers[id.index()];
            current_offset = roundup(current_offset, shdr.sh_addralign());
            shdr.set_sh_addr(current_offset);
            current_offset += shdr.sh_size();
        }

        let total_size = roundup(current_offset - segment_start, page_size);

        if total_size == 0 {
            return None;
        }

        *base_offset += total_size;
        Some(ElfSegment {
            offset: VmOffset::new(segment_start),
            prot: self.def.init_prot,
            len: total_size,
            page_size,
            content: SegmentContent::Scattered(copy_regions),
        })
    }
}
