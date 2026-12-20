#![cfg(all(target_os = "linux", any(feature = "std", feature = "use-syscall")))]

mod fixtures;

use elf_loader::{
    AddressSpaceId, Domain, Loader, Relocator, Result,
    arch::NativeArch,
    input::ElfBinary,
    memory::{RegionAccess, VmAddr},
    observer::{RelocatedEvent, RelocationObserver, SymbolBindingEvent},
    relocation::BindingMode,
    tls::TlsResolver,
};
use fixtures::compile;
use std::{ffi::OsStr, fs, os::unix::ffi::OsStrExt};

#[cfg(feature = "object")]
#[test]
fn observe_dynamic_and_object() -> Result<()> {
    use elf_loader::{
        elf::ElfSectionId,
        image::SymbolMap,
        memory::ImageMemory,
        observer::{
            BeforeLoadEvent, LoadHeaders, LoadObserver, RelocatedImage, SectionLayoutEvent,
        },
    };

    struct Observe;
    impl LoadObserver<usize> for Observe {
        fn on_before_load(&mut self, mut event: BeforeLoadEvent<'_, usize>) -> Result<()> {
            match event.headers() {
                LoadHeaders::Program(phdrs) => {
                    assert!(!phdrs.is_empty());
                    assert!(event.is_dynamic());
                }
                LoadHeaders::Object(sections) => {
                    let text = sections.find_section(".text").unwrap();
                    assert!(sections.mapped_section(text).is_none());
                    let mut scratch = Vec::new();
                    let bytes = sections.read_section_bytes(event.reader(), text, &mut scratch)?;
                    assert!(!bytes.is_empty());
                    assert!(!event.is_dynamic());
                }
            }
            *event.user_data_mut() += 1;
            Ok(())
        }

        fn on_section_layout(&mut self, event: &mut SectionLayoutEvent<'_>) -> Result<()> {
            // Skip the reserved null section.
            event.skip(ElfSectionId::new(0));
            Ok(())
        }
    }

    impl RelocationObserver for Observe {
        fn on_relocated<D: Send + Sync + 'static, R: RegionAccess, T: TlsResolver<NativeArch>>(
            &mut self,
            mut event: RelocatedEvent<'_, D, NativeArch, R, T>,
        ) -> Result<()> {
            assert!(!event.lifecycle_mut().init().is_empty());
            event.lifecycle_mut().init_mut().clear();
            match event.image_mut() {
                RelocatedImage::Dynamic(image) => assert_ne!(image.dynamic_addr().get(), 0),
                RelocatedImage::Object(object) => {
                    let sections = object.sections();
                    assert!(sections.mapped_section(ElfSectionId::new(0)).is_none());
                    assert!(
                        sections
                            .mapped_section(ElfSectionId::new(sections.headers().len()))
                            .is_none()
                    );
                    let text = sections
                        .mapped_section(sections.find_section(".text").unwrap())
                        .unwrap();
                    assert!(
                        object
                            .memory()
                            .host_ptr_range(VmAddr::new(text.sh_addr()), text.sh_size())
                            .is_some()
                    );
                    assert!(object.symbols().any(|symbol| symbol.name() == b"points"));
                    object.set_exports(SymbolMap::empty());
                }
            }
            Ok(())
        }
    }

    let loader = Loader::new().with_data::<usize>();
    let mut run = loader
        .run(Domain::native(AddressSpaceId::PROCESS))
        .with_observer(Observe);
    let so = compile(
        "tests/fixtures/points.c",
        "observe.so",
        &["-shared", "-fPIC"],
    );
    let obj = compile("tests/fixtures/points.c", "observe.o", &["-c"]);
    let dynamic = run.load_dynamic(so)?;
    let object = run.load_object(obj)?;
    assert_eq!(*dynamic.user_data(), 1);
    assert_eq!(*object.user_data(), 1);

    let relocator = Relocator::new();
    let mut observer = Observe;
    let dynamic = relocator
        .run(dynamic)
        .with_observer(&mut observer)
        .relocate()?;
    let object = relocator
        .run(object)
        .with_observer(&mut observer)
        .relocate()?;
    // The constructor normally sets points to 40. The object also hides its exports.
    let points = unsafe { dynamic.require::<extern "C" fn() -> i32>("points") }?;
    assert_eq!(points(), 0);
    assert!(unsafe { object.get::<extern "C" fn() -> i32>("points") }?.is_none());
    Ok(())
}

struct OverrideAdd;

impl RelocationObserver for OverrideAdd {
    fn on_symbol_binding<D: Send + Sync + 'static, R: RegionAccess, T: TlsResolver<NativeArch>>(
        &mut self,
        event: &mut SymbolBindingEvent<'_, D, NativeArch, R, T>,
    ) -> Result<()> {
        extern "C" fn multiply(a: i32, b: i32) -> i32 {
            a * b
        }
        if event.symbol_name() == b"example_add" {
            event.set_resolved_addr(VmAddr::from_ptr(multiply as *const ()));
        }
        Ok(())
    }
}

#[test]
fn override_constructor_call() -> Result<()> {
    let path = compile(
        "examples/library/example.c",
        "example.so",
        &["-shared", "-fPIC"],
    );
    let bytes = fs::read(OsStr::from_bytes(path.as_bytes())).unwrap();
    let raw = Loader::new()
        .run(Domain::native(AddressSpaceId::PROCESS))
        .load_dynamic(ElfBinary::new("embedded.so", &bytes))?;
    let library = Relocator::new()
        .defer_init()
        .run(raw)
        .with_binding(BindingMode::Eager)
        .with_observer(OverrideAdd)
        .relocate()?;

    // The constructor stores example_add(3, 4). The override multiplies them.
    let value = unsafe { library.require::<extern "C" fn() -> i32>("example_value") }?;
    assert_eq!(value(), 0);
    library.initialize()?;
    assert_eq!(value(), 12);
    Ok(())
}

#[test]
fn retry_failed_load_rollback() -> Result<()> {
    use elf_loader::{Error, LinkContext, Linker, error::CustomError, observer::LoadObserver};

    struct RejectInit;
    impl LoadObserver for RejectInit {}
    impl RelocationObserver for RejectInit {
        fn on_relocated<D: Send + Sync + 'static, R: RegionAccess, T: TlsResolver<NativeArch>>(
            &mut self,
            mut event: RelocatedEvent<'_, D, NativeArch, R, T>,
        ) -> Result<()> {
            event
                .lifecycle_mut()
                .set_init_hook(|_| Err(CustomError::message("init rejected").into()));
            Ok(())
        }
    }

    let path = compile(
        "tests/fixtures/points.c",
        "rollback.so",
        &["-shared", "-fPIC"],
    );
    let linker = Linker::new();
    let mut run = linker.run().with_observer(RejectInit);
    let mut owner = LinkContext::for_process();
    let mut other = LinkContext::for_process();
    let prepared = run.prepare_load(&mut owner, path)?;
    let published = run.relocate(prepared)?.publish(&mut owner)?;
    assert_eq!(published.modules(), &[published.id()]);
    assert!(!owner.module(published.id())?.state().is_initialized());
    let published = published.rollback(&mut other).unwrap_err().acquisition;
    let failed = published.initialize().unwrap_err();
    let failed = failed.rollback(&mut other).unwrap_err().acquisition;
    let error = failed.rollback(&mut owner)?;
    assert!(matches!(error, Error::Custom(CustomError::Message(msg)) if msg == "init rejected"));
    assert!(owner.is_empty());
    Ok(())
}

#[cfg(feature = "lazy-binding")]
#[test]
fn late_host_symbol() -> Result<()> {
    use elf_loader::{
        Error, LinkContext,
        error::{LinkContextError, LinkerError},
        image::{SyntheticModule, SyntheticSymbol},
        lazy::NativeLazyBinder,
        linker::{ExternalModule, ModuleSpec},
    };

    extern "C" fn host_points() -> i32 {
        100
    }
    let path = compile(
        "tests/fixtures/plugin.c",
        "late.so",
        &["-shared", "-fPIC", "-Wl,-z,lazy"],
    );
    let mut context = LinkContext::for_process();
    let raw = Loader::new()
        .run(context.domain().clone())
        .load_dynamic(path)?;
    let plugin = Relocator::new()
        .with_lazy_binder(NativeLazyBinder::new())
        .run(raw)
        .with_binding(BindingMode::Lazy)
        .with_global_scope(context.global_scope())?
        .relocate()?;

    let host = SyntheticModule::new(
        context.domain(),
        "host",
        [SyntheticSymbol::function(
            c"points",
            host_points as *const (),
        )],
    );
    let lease = context.insert(ModuleSpec::new("host", host))?;
    context.promote_global(lease.id())?;
    let score = unsafe { plugin.require::<extern "C" fn() -> i32>("score") }?;
    assert_eq!(score(), 102);
    // Resolving all slots does not make an external lazy image shareable.
    assert!(matches!(
        ExternalModule::try_from(plugin),
        Err(Error::Linker(LinkerError::Context { reason }))
            if matches!(*reason, LinkContextError::LazyBindingImport { .. })
    ));
    context.release(lease)?;
    Ok(())
}

#[cfg(feature = "lazy-binding")]
#[test]
fn lazy_constructor_calls_plt() -> Result<()> {
    use elf_loader::lazy::NativeLazyBinder;

    let path = compile(
        "examples/library/example.c",
        "lazy-init.so",
        &["-shared", "-fPIC", "-Wl,-z,lazy"],
    );
    let raw = Loader::new()
        .run(Domain::native(AddressSpaceId::PROCESS))
        .load_dynamic(path)?;
    let library = Relocator::new()
        .with_lazy_binder(NativeLazyBinder::new())
        .run(raw)
        .with_binding(BindingMode::Lazy)
        .relocate()?;
    let value = unsafe { library.require::<extern "C" fn() -> i32>("example_value") }?;
    assert_eq!(value(), 7);
    Ok(())
}

#[cfg(feature = "lazy-binding")]
#[test]
fn lazy_lookup_retains_original_group() -> Result<()> {
    use elf_loader::{LinkContext, Linker, lazy::NativeLazyBinder, linker::SearchPathResolver};

    compile(
        "tests/fixtures/points.c",
        "libpoints.so",
        &["-shared", "-fPIC"],
    );
    compile(
        "tests/fixtures/plugin.c",
        "libplugin.so",
        &[
            "-shared",
            "-fPIC",
            "-Wl,-z,lazy",
            "-L.",
            "-lpoints",
            "-Wl,-rpath,$ORIGIN",
        ],
    );
    let root = compile(
        "tests/fixtures/points.c",
        "root.so",
        &[
            "-shared",
            "-fPIC",
            "-L.",
            "-Wl,--no-as-needed",
            "-lplugin",
            "-Wl,-rpath,$ORIGIN",
        ],
    );
    let mut search = SearchPathResolver::new();
    search.push_rpath().push_runpath();
    let linker = Linker::new().with_resolver(search).map_relocator(|r| {
        r.with_lazy_binder(NativeLazyBinder::new())
            .with_binding(BindingMode::Lazy)
    });
    let mut context = LinkContext::for_process();
    let root_lease = linker.run().load(&mut context, root)?.lease;
    let root = root_lease.id();
    let plugin = context.module(root)?.direct_deps().next().unwrap();
    let lease = context.acquire(plugin)?;
    context.release(root_lease)?;
    assert!(context.contains_module(root)?);

    // Both the root and the dependency export points. The root still comes first.
    let module = context.module(plugin)?;
    let score = unsafe { module.require::<extern "C" fn() -> i32>("score") }?;
    assert_eq!(score(), 42);
    assert!(context.module(plugin)?.reloc_deps().any(|id| id == root));

    context.release(lease)?;
    assert!(context.is_empty());
    Ok(())
}

#[cfg(all(feature = "lazy-binding", target_arch = "x86_64"))]
#[test]
fn relro_is_read_only_without_jump_slots() -> Result<()> {
    use elf_loader::{elf::ElfProgramType, image::Module, lazy::NativeLazyBinder};

    let path = compile(
        "tests/fixtures/points.c",
        "no-plt.so",
        &["-shared", "-fPIC", "-Wl,-z,relro,-z,lazy"],
    );
    let raw = Loader::new()
        .run(Domain::native(AddressSpaceId::PROCESS))
        .load_dynamic(path)?;
    let relro = raw
        .phdrs()
        .iter()
        .find(|p| p.program_type() == ElfProgramType::GNU_RELRO)
        .unwrap();
    let addr = (raw.memory().base() + relro.p_vaddr()).get();
    let library = Relocator::new()
        .with_lazy_binder(NativeLazyBinder::new())
        .run(raw)
        .with_binding(BindingMode::Lazy)
        .relocate()?;
    let maps = fs::read_to_string("/proc/self/maps").unwrap();
    let permissions = maps.lines().find_map(|line| {
        let mut fields = line.split_whitespace();
        let (start, end) = fields.next()?.split_once('-')?;
        let range = usize::from_str_radix(start, 16).ok()?..usize::from_str_radix(end, 16).ok()?;
        range.contains(&addr).then(|| fields.next().unwrap())
    });
    assert_eq!(permissions, Some("r--p"));
    drop(library);
    Ok(())
}
