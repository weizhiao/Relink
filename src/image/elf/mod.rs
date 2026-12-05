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
    lazy::{LazyBinder, SupportLazy},
    memory::{HostRegion, RegionAccess, VmAddr},
    observer::RelocationObserver,
    relocation::{ObjectArch, Relocatable, RelocateArgs, RelocationArch},
    runtime::Domain,
    tls::TlsResolver,
};

pub(crate) use dynamic::DynamicInfo;
pub use dynamic::RawDynamic;
pub use exec::StaticExec;
#[cfg(feature = "object")]
pub use object::{LoadedObject, RawObject};

/// A mapped but unrelocated ELF image.
///
/// This is the type returned by [`crate::LoaderRun::load`]. It can hold a raw shared
/// object, executable, or relocatable object depending on the ELF input.
///
/// The optional `Arch` type parameter is forwarded to every variant, including
/// relocatable objects, so a raw image always belongs to one relocation domain.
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

impl<D: Send + Sync + 'static, Arch: RelocationArch, R: RegionAccess, Tls: TlsResolver<Arch>>
    SupportLazy for RawElf<D, Arch, R, Tls>
{
}

/// A fully relocated and ready-to-use ELF module.
///
/// This is the result of relocating a [`RawElf`] with [`crate::Relocator`].
/// Loaded images retain the dependencies that were actually used during relocation.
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
    Object(LoadedObject<D, Arch, R, Tls>),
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

    /// Gets the ELF image identity used for diagnostics.
    #[inline]
    pub fn name(&self) -> &[u8] {
        self.path().file_name()
    }

    /// Returns the entry point of the ELF file.
    #[inline]
    pub fn entry(&self) -> usize {
        match self {
            RawElf::Dynamic(dynamic) => dynamic.entry(),
            RawElf::Static(exec) => exec.entry(),
            #[cfg(feature = "object")]
            RawElf::Object(_) => 0,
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
            RawElf::Static(exec) => exec.phdrs(),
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
    /// Consumes a dynamic image, returning `None` for other variants.
    #[inline]
    pub fn into_dynamic(self) -> Option<LoadedCore<D, Arch, R, Tls>> {
        match self {
            LoadedElf::Dynamic(dynamic) => Some(dynamic),
            _ => None,
        }
    }

    /// Consumes a static image, returning `None` for other variants.
    #[inline]
    pub fn into_static(self) -> Option<StaticExec<D, Arch, R, Tls>> {
        match self {
            LoadedElf::Static(exec) => Some(exec),
            _ => None,
        }
    }

    /// Consumes an object file, returning `None` for other variants.
    #[cfg(feature = "object")]
    #[inline]
    pub fn into_object(self) -> Option<LoadedObject<D, Arch, R, Tls>> {
        match self {
            LoadedElf::Object(object) => Some(object),
            _ => None,
        }
    }

    /// Borrows a dynamic image, returning `None` for other variants.
    #[inline]
    pub fn as_dynamic(&self) -> Option<&LoadedCore<D, Arch, R, Tls>> {
        match self {
            LoadedElf::Dynamic(dynamic) => Some(dynamic),
            _ => None,
        }
    }

    /// Borrows a static image, returning `None` for other variants.
    #[inline]
    pub fn as_static(&self) -> Option<&StaticExec<D, Arch, R, Tls>> {
        match self {
            LoadedElf::Static(exec) => Some(exec),
            _ => None,
        }
    }

    /// Borrows an object file, returning `None` for other variants.
    #[cfg(feature = "object")]
    #[inline]
    pub fn as_object(&self) -> Option<&LoadedObject<D, Arch, R, Tls>> {
        match self {
            LoadedElf::Object(object) => Some(object),
            _ => None,
        }
    }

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

    /// Gets the ELF image identity used for diagnostics.
    #[inline]
    pub fn name(&self) -> &[u8] {
        self.path().file_name()
    }

    /// Returns whether `addr` is inside this image's mapped memory.
    #[inline]
    pub fn contains_addr(&self, addr: VmAddr) -> bool {
        match self {
            LoadedElf::Dynamic(dynamic) => dynamic.segments().contains_addr(addr),
            LoadedElf::Static(exec) => exec.segments().contains_addr(addr),
            #[cfg(feature = "object")]
            LoadedElf::Object(object) => object.segments().contains_addr(addr),
        }
    }
}

impl<D: Send + Sync + 'static, Arch: ObjectArch, R: RegionAccess, Tls: TlsResolver<Arch>>
    Relocatable<D> for RawElf<D, Arch, R, Tls>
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

    fn relocate<Obs, Binder>(
        self,
        args: RelocateArgs<'_, Arch, Obs, Binder>,
    ) -> Result<Self::Output>
    where
        Obs: RelocationObserver<Arch> + ?Sized,
        Binder: LazyBinder<Arch> + ?Sized,
    {
        match self {
            RawElf::Dynamic(dynamic) => {
                Ok(LoadedElf::Dynamic(Relocatable::relocate(dynamic, args)?))
            }
            RawElf::Static(exec) => Ok(LoadedElf::Static(exec)),
            #[cfg(feature = "object")]
            RawElf::Object(relocatable) => {
                Ok(LoadedElf::Object(Relocatable::relocate(relocatable, args)?))
            }
        }
    }
}
