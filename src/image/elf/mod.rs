mod dynamic;
mod exec;
#[cfg(feature = "object")]
mod object;

use crate::{
    Result,
    arch::NativeArch,
    elf::ElfPhdr,
    image::LoadedCore,
    input::Path,
    lazy::LazyBinder,
    memory::{HostRegion, RegionAccess, VmAddr},
    observer::RelocationObserver,
    relocation::{Relocatable, RelocateArgs, RelocationArch},
    runtime::Domain,
    tls::TlsResolver,
};

pub(crate) use dynamic::DynamicInfo;
pub use dynamic::RawDynamic;
pub use exec::StaticExec;
#[cfg(feature = "object")]
pub use object::RawObject;

/// A mapped ELF image returned by [`crate::loader::LoaderRun::load`].
/// Dynamic images and objects still require relocation.
#[derive(Debug)]
pub enum RawElf<D, Arch = NativeArch, R: RegionAccess = HostRegion, Tls: TlsResolver<Arch> = ()>
where
    D: Send + Sync + 'static,
    Arch: RelocationArch,
{
    /// An image with a `PT_DYNAMIC` segment.
    Dynamic(RawDynamic<D, Arch, R, Tls>),

    /// A mapped image without a `PT_DYNAMIC` segment.
    Static(StaticExec<D, Arch, R, Tls>),

    /// A relocatable object file (typically `.o`).
    #[cfg(feature = "object")]
    Object(RawObject<D, Arch, R, Tls>),
}

/// The result of relocating a [`RawElf`] with [`crate::Relocator`].
///
/// Dynamic images and objects retain the entire local lookup scope, including
/// unused modules. Keep global providers alive separately through finalization.
#[derive(Debug)]
pub enum LoadedElf<
    D: Send + Sync + 'static,
    Arch: RelocationArch = NativeArch,
    R: RegionAccess = HostRegion,
    Tls: TlsResolver<Arch> = (),
> {
    /// A relocated image with a `PT_DYNAMIC` segment.
    Dynamic(LoadedCore<D, Arch, R, Tls>),

    /// A mapped image without a `PT_DYNAMIC` segment.
    Static(StaticExec<D, Arch, R, Tls>),

    /// A relocated object file.
    #[cfg(feature = "object")]
    Object(LoadedCore<D, Arch, R, Tls>),
}

// Keep this impl manual so cloning a loaded image wrapper does not require D, Arch, or R to be Clone.
impl<D: Send + Sync + 'static, Arch: RelocationArch, R: RegionAccess, Tls: TlsResolver<Arch>> Clone
    for LoadedElf<D, Arch, R, Tls>
{
    #[inline]
    fn clone(&self) -> Self {
        match self {
            Self::Dynamic(dynamic) => Self::Dynamic(dynamic.clone()),
            Self::Static(exec) => Self::Static(exec.clone()),
            #[cfg(feature = "object")]
            Self::Object(object) => Self::Object(object.clone()),
        }
    }
}

impl<D: Send + Sync + 'static, Arch: RelocationArch, R: RegionAccess, Tls: TlsResolver<Arch>>
    RawElf<D, Arch, R, Tls>
{
    /// Returns the loader source path or caller-provided source identifier.
    #[inline]
    pub fn path(&self) -> &Path {
        match self {
            RawElf::Dynamic(dynamic) => dynamic.path(),
            RawElf::Static(exec) => exec.path(),
            #[cfg(feature = "object")]
            RawElf::Object(object) => object.path(),
        }
    }

    /// Returns the final component of the image path.
    #[inline]
    pub fn name(&self) -> &[u8] {
        self.path().file_name()
    }

    /// Returns the runtime entry address, or `None` for objects and images without an entry point.
    #[inline]
    pub fn entry(&self) -> Option<VmAddr> {
        match self {
            RawElf::Dynamic(dynamic) => dynamic.entry(),
            RawElf::Static(exec) => exec.entry(),
            #[cfg(feature = "object")]
            RawElf::Object(_) => None,
        }
    }

    /// Returns the bytes of the interpreter path, excluding the NUL terminator.
    #[inline]
    pub fn interp(&self) -> Option<&[u8]> {
        match self {
            RawElf::Dynamic(dynamic) => dynamic.interp(),
            RawElf::Static(exec) => exec.interp(),
            #[cfg(feature = "object")]
            RawElf::Object(_) => None,
        }
    }

    /// Returns the program headers of the ELF file.
    #[inline]
    pub fn phdrs(&self) -> Option<&[ElfPhdr<Arch::Layout>]> {
        match self {
            RawElf::Dynamic(dynamic) => Some(dynamic.phdrs()),
            RawElf::Static(exec) => Some(exec.phdrs()),
            #[cfg(feature = "object")]
            RawElf::Object(_) => None,
        }
    }

    /// Returns the base address of the ELF file.
    #[inline]
    pub fn base(&self) -> VmAddr {
        match self {
            RawElf::Dynamic(dynamic) => dynamic.segments().base(),
            RawElf::Static(exec) => exec.base(),
            #[cfg(feature = "object")]
            RawElf::Object(object) => object.segments().base(),
        }
    }
}

impl<D: Send + Sync + 'static, Arch: RelocationArch, R: RegionAccess, Tls: TlsResolver<Arch>>
    LoadedElf<D, Arch, R, Tls>
{
    /// Returns the loader source path or caller-provided source identifier.
    #[inline]
    pub fn path(&self) -> &Path {
        match self {
            LoadedElf::Dynamic(dynamic) => dynamic.path(),
            LoadedElf::Static(exec) => exec.path(),
            #[cfg(feature = "object")]
            LoadedElf::Object(object) => object.path(),
        }
    }

    /// Returns the final component of the image path.
    #[inline]
    pub fn name(&self) -> &[u8] {
        self.path().file_name()
    }
}

impl<D: Send + Sync + 'static, Arch: RelocationArch, R: RegionAccess, Tls: TlsResolver<Arch>>
    Relocatable for RawElf<D, Arch, R, Tls>
{
    type Output = LoadedElf<D, Arch, R, Tls>;
    type Arch = Arch;
    type Tls = Tls;

    fn domain(&self) -> &Domain<Arch, Tls> {
        match self {
            Self::Dynamic(image) => Relocatable::domain(image),
            Self::Static(image) => image.domain(),
            #[cfg(feature = "object")]
            Self::Object(image) => Relocatable::domain(image),
        }
    }

    unsafe fn relocate<Obs, Binder>(
        self,
        args: RelocateArgs<'_, Arch, Binder>,
        observer: &mut Obs,
    ) -> Result<Self::Output>
    where
        Obs: RelocationObserver<Arch> + ?Sized,
        Binder: LazyBinder<Arch> + ?Sized,
    {
        match self {
            RawElf::Dynamic(dynamic) => {
                unsafe { dynamic.relocate(args, observer) }.map(LoadedElf::Dynamic)
            }
            RawElf::Static(exec) => {
                args.binding.check_lazy_support(false)?;
                Ok(LoadedElf::Static(exec))
            }
            #[cfg(feature = "object")]
            RawElf::Object(relocatable) => {
                unsafe { relocatable.relocate(args, observer) }.map(LoadedElf::Object)
            }
        }
    }
}
