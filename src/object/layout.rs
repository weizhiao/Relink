use super::{ObjectBackend, ObjectSections};
use crate::{
    AlignedBytes, MmapError, ParseShdrError, Result,
    elf::{
        ElfLayout, ElfRelEntry, ElfSectionFlags, ElfSectionId, ElfSectionType, ElfShdr, ElfWord,
    },
    entity::{EntityRef, PrimaryMap},
    input::{ElfReader, ElfReaderExt},
    memory::{ImageMemory, RegionAccess, VmAddr, VmOffset, roundup},
    observer::{LoadObserver, SectionLayoutEvent},
    os::{Mmap, ProtFlags, SpaceInit, SpaceLayout},
    relocation::RelocationArch,
    segment::{
        CopyRegion, ElfSegment, ElfSegments, MemoryProtection, SegmentContent, populate_segments,
        protect_segments,
    },
    sync::Arc,
};
use alloc::vec::Vec;
use core::{mem::size_of, ptr::NonNull};
use hashbrown::HashMap;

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

/// Manages segments created from ELF section headers
pub(crate) struct SectionSegments {
    core: SectionSegmentSet,
    init: SectionSegmentSet,
}

pub(crate) struct ObjectLayout<R: RegionAccess> {
    pub(crate) sections: SectionSegments,
    pub(crate) segments: ObjectSegments<R>,
    pub(crate) slots: PltGotSection,
}

pub(crate) struct ObjectSegments<R: RegionAccess> {
    core: ElfSegments<R>,
    init: Option<ElfSegments<R>>,
}

impl<R: RegionAccess> ObjectSegments<R> {
    #[inline]
    pub(crate) const fn new(core: ElfSegments<R>, init: Option<ElfSegments<R>>) -> Self {
        Self { core, init }
    }

    #[inline]
    pub(crate) fn init(&self) -> Option<&ElfSegments<R>> {
        self.init.as_ref()
    }

    #[inline]
    pub(crate) fn view(&self) -> ObjectSegmentView<'_, R> {
        ObjectSegmentView::new(&self.core, self.init.as_ref())
    }

    #[inline]
    pub(crate) fn base_for(&self, lifetime: SectionLifetime) -> VmAddr {
        match lifetime {
            SectionLifetime::Core => self.core.base(),
            SectionLifetime::Init => self
                .init()
                .map(ElfSegments::base)
                .unwrap_or_else(|| self.core.base()),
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
        Err(MmapError::InvalidMappedRegionRange.into())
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
pub(crate) const STAGING_SECTION_GROUP: SectionGroup = SectionGroup(4);

/// Lifetime class for sections placed in a runtime layout group.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SectionLifetime {
    /// Section memory is retained for the object lifetime.
    Core,
    /// Section memory may be released after initialization completes.
    Init,
}

#[derive(Clone, Copy)]
pub(crate) struct SectionGroupDef {
    init_prot: ProtFlags,
    final_prot: ProtFlags,
    order: usize,
    lifetime: SectionLifetime,
}

impl SectionGroupDef {
    #[inline]
    pub(crate) const fn new(
        init_prot: ProtFlags,
        final_prot: ProtFlags,
        order: usize,
        lifetime: SectionLifetime,
    ) -> Self {
        Self {
            init_prot,
            final_prot,
            order,
            lifetime,
        }
    }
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
        self.defs
            .push(SectionGroupDef::new(init_prot, final_prot, order, lifetime))
    }

    pub(crate) fn sorted_defs(&self) -> Vec<(SectionGroup, SectionGroupDef)> {
        let mut defs: Vec<_> = self.defs.iter().map(|(group, def)| (group, *def)).collect();
        defs.sort_by_key(|(group, def)| {
            (
                def.order,
                matches!(def.lifetime, SectionLifetime::Init),
                group.index(),
            )
        });
        defs
    }

    #[inline]
    pub(crate) fn def(&self, group: SectionGroup) -> Option<SectionGroupDef> {
        self.defs.get(group).copied()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum SectionPlacement {
    Place(SectionGroup),
    Skip,
}

/// Final object section layout choices collected from [`SectionLayoutEvent`].
pub(crate) struct SectionLayoutPlan {
    groups: Arc<SectionGroups>,
    placements: Vec<SectionPlacement>,
}

impl SectionLayoutPlan {
    #[inline]
    pub(crate) fn placement(&self, id: ElfSectionId) -> SectionPlacement {
        self.placements[id.index()]
    }

    #[inline]
    fn placement_group_def(
        &self,
        id: ElfSectionId,
    ) -> Result<Option<(SectionGroup, SectionGroupDef)>> {
        match self.placement(id) {
            SectionPlacement::Place(group) => self
                .groups
                .def(group)
                .map(|def| (group, def))
                .map(Some)
                .ok_or_else(|| {
                    ParseShdrError::malformed("section layout group is not defined").into()
                }),
            SectionPlacement::Skip => Ok(None),
        }
    }
}

fn default_section_group(flags: ElfSectionFlags) -> SectionGroup {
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

fn create_section_plan<L: ElfLayout>(
    sections: &ObjectSections<L>,
    groups: Arc<SectionGroups>,
    placement_overrides: Vec<Option<SectionPlacement>>,
) -> SectionLayoutPlan {
    debug_assert_eq!(sections.headers().len(), placement_overrides.len());

    let placements = sections
        .headers()
        .iter()
        .enumerate()
        .map(|(index, shdr)| {
            placement_overrides[index].unwrap_or_else(|| {
                if shdr.flags().contains(ElfSectionFlags::ALLOC) {
                    SectionPlacement::Place(default_section_group(shdr.flags()))
                } else {
                    SectionPlacement::Place(STAGING_SECTION_GROUP)
                }
            })
        })
        .collect();
    SectionLayoutPlan { groups, placements }
}

fn add_slot_section<L: ElfLayout>(
    sections: &mut ObjectSections<L>,
    name: &str,
    count: usize,
    entry_size: usize,
    alignment: usize,
    flags: ElfSectionFlags,
) -> Result<Option<ElfSectionId>> {
    if count == 0 {
        return Ok(None);
    }
    let size = count
        .checked_mul(entry_size)
        .filter(|&size| size != 0 && L::Word::from_usize(size).to_usize() == size)
        .ok_or_else(|| ParseShdrError::malformed("invalid relocation slot section size"))?;
    let header = ElfShdr::nobits(ElfSectionFlags::ALLOC | flags, size, alignment, entry_size);
    Ok(Some(sections.push_section(name, header)))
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
            return Err(ParseShdrError::malformed("section mapping range is empty").into());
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
        sections: &mut ObjectSections<Arch::Layout>,
        object: &impl ElfReader,
        page_size: usize,
        groups: Arc<SectionGroups>,
        observer: &mut Obs,
        mapper: &M,
    ) -> Result<ObjectLayout<M::Region>>
    where
        D: Send + Sync + 'static,
        Obs: LoadObserver<D, Arch>,
        M: Mmap + ?Sized,
    {
        let mut pltgot = PltGotSection::reserve::<Arch>(sections.headers(), object)?;

        let word_size = size_of::<<Arch::Layout as ElfLayout>::Word>();
        let got = add_slot_section(
            sections,
            ".relink.got",
            pltgot.got.len(),
            word_size,
            word_size,
            ElfSectionFlags::WRITE,
        )?;
        let plt = add_slot_section(
            sections,
            ".relink.plt",
            pltgot.plt.len(),
            Arch::ObjectBackend::PLT_ENTRY_SIZE,
            word_size,
            ElfSectionFlags::EXECINSTR,
        )?;
        let mut event = SectionLayoutEvent::new(sections);
        observer.on_section_layout(&mut event)?;
        let placement_overrides = event.into_placements();
        let plan = create_section_plan(sections, groups, placement_overrides);
        let mut units = create_section_units::<Arch::Layout>(&plan);

        for (index, shdr) in sections.headers_mut().iter_mut().enumerate() {
            let id = ElfSectionId::new(index);
            if let Some((group, _)) = plan.placement_group_def(id)? {
                add_section_to_units(&mut units, group, shdr)?
            }
        }
        let mut core = SectionSegmentSet::default();
        let mut init = SectionSegmentSet::default();
        for (_, unit) in &mut units {
            let segment_set = match unit.lifetime {
                SectionLifetime::Core => &mut core,
                SectionLifetime::Init => &mut init,
            };
            if let Some(segment) = unit.create_segment(&mut segment_set.total_size, page_size) {
                segment_set.push(segment, unit.final_prot);
            }
        }
        drop(units);

        let section_segments = Self { core, init };
        let segments = section_segments.load_segments(mapper, object)?;
        Self::rebase_loaded_sections(sections.headers_mut(), &plan, &segments)?;
        sections.set_layout_metadata(&plan.placements);
        let mapped_address = |id| {
            sections
                .section_is_mapped(id)
                .then(|| VmAddr::new(sections.section(id).sh_addr()))
        };
        if let Some(base) = got.and_then(mapped_address) {
            pltgot.got_base = base;
        } else {
            pltgot.got.clear();
            pltgot.got_base = sections
                .find_section(".got")
                .and_then(mapped_address)
                .unwrap_or_else(VmAddr::null);
        }
        if let Some(base) = plt.and_then(mapped_address) {
            pltgot.plt_base = base;
        } else {
            pltgot.plt.clear();
        }
        Ok(ObjectLayout {
            sections: section_segments,
            segments,
            slots: pltgot,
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
        Ok(ObjectSegments::new(core, init))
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
        plan: &SectionLayoutPlan,
        segments: &ObjectSegments<R>,
    ) -> Result<()>
    where
        R: RegionAccess,
    {
        for (index, shdr) in shdrs.iter_mut().enumerate() {
            let Some((_, group_def)) = plan.placement_group_def(ElfSectionId::new(index))? else {
                continue;
            };
            let base = segments.base_for(group_def.lifetime);
            let address = (base + VmOffset::new(shdr.sh_addr())).get();
            let last = address
                .checked_add(shdr.sh_size().saturating_sub(1))
                .ok_or(MmapError::InvalidMappedRegionRange)?;
            if L::Word::from_usize(last).to_usize() != last {
                return Err(MmapError::InvalidMappedRegionRange.into());
            }
            shdr.set_sh_addr(address);
        }

        Ok(())
    }
}

/// Manages PLT (Procedure Linkage Table) and GOT (Global Offset Table) sections
pub(crate) struct PltGotSection {
    pub(super) got_base: VmAddr,
    pub(super) plt_base: VmAddr,
    pub(super) got: HashMap<usize, usize>,
    pub(super) plt: HashMap<usize, usize>,
}

impl PltGotSection {
    fn reserve<Arch: RelocationArch>(
        shdrs: &[ElfShdr<Arch::Layout>],
        reader: &impl ElfReader,
    ) -> Result<Self> {
        let mut got = HashMap::new();
        let mut plt = HashMap::new();
        let mut scratch = AlignedBytes::default();
        for section in shdrs
            .iter()
            .filter(|s| s.section_type() == Arch::Relocation::SECTION_TYPE)
        {
            for rel in reader.read_slice::<Arch::Relocation>(
                section.sh_offset(),
                section.sh_size(),
                &mut scratch,
            )? {
                if Arch::ObjectBackend::needs_got(rel.r_type()) {
                    let next = got.len();
                    got.entry(rel.r_symbol()).or_insert(next);
                }
                if Arch::ObjectBackend::needs_plt(rel.r_type()) {
                    let next = plt.len();
                    plt.entry(rel.r_symbol()).or_insert(next);
                }
            }
        }
        Ok(Self {
            got,
            plt,
            got_base: VmAddr::null(),
            plt_base: VmAddr::null(),
        })
    }
}

struct SectionUnit<'shdr, L: ElfLayout> {
    init_prot: ProtFlags,
    final_prot: ProtFlags,
    lifetime: SectionLifetime,
    content_sections: Vec<&'shdr mut ElfShdr<L>>,
    zero_sections: Vec<&'shdr mut ElfShdr<L>>,
}

impl<'shdr, L: ElfLayout> SectionUnit<'shdr, L> {
    fn new(init_prot: ProtFlags, final_prot: ProtFlags, lifetime: SectionLifetime) -> Self {
        Self {
            init_prot,
            final_prot,
            lifetime,
            content_sections: Vec::new(),
            zero_sections: Vec::new(),
        }
    }

    fn add_section(&mut self, shdr: &'shdr mut ElfShdr<L>) {
        if shdr.section_type() == ElfSectionType::NOBITS {
            self.zero_sections.push(shdr);
        } else {
            self.content_sections.push(shdr);
        }
    }

    fn create_segment(&mut self, base_offset: &mut usize, page_size: usize) -> Option<ElfSegment> {
        let segment_start = *base_offset;

        let mut current_offset = segment_start;
        let mut copy_regions = Vec::new();
        for shdr in &mut self.content_sections {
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

        for shdr in &mut self.zero_sections {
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
            prot: self.init_prot,
            len: total_size,
            page_size,
            content: SegmentContent::Scattered(copy_regions),
        })
    }
}

fn create_section_units<L: ElfLayout>(
    plan: &SectionLayoutPlan,
) -> Vec<(SectionGroup, SectionUnit<'_, L>)> {
    plan.groups
        .sorted_defs()
        .into_iter()
        .map(|(group, def)| {
            (
                group,
                SectionUnit::new(def.init_prot, def.final_prot, def.lifetime),
            )
        })
        .collect()
}

fn add_section_to_units<'shdr, L: ElfLayout>(
    units: &mut [(SectionGroup, SectionUnit<'shdr, L>)],
    group: SectionGroup,
    shdr: &'shdr mut ElfShdr<L>,
) -> Result<()> {
    let Some((_, unit)) = units
        .iter_mut()
        .find(|(unit_group, _)| *unit_group == group)
    else {
        return Err(ParseShdrError::malformed("section layout group is not defined").into());
    };
    unit.add_section(shdr);
    Ok(())
}
