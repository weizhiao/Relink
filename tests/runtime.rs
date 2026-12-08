#![cfg(all(target_os = "linux", any(feature = "std", feature = "use-syscall")))]

mod fixtures;

use elf_loader::{LinkContext, Linker, Result, linker::SearchPathResolver, memory::VmAddr};
use fixtures::compile;

#[test]
fn load_plugin() -> Result<()> {
    let points = compile(
        "tests/fixtures/points.c",
        "libpoints.so",
        &["-fPIC", "-shared"],
    );
    let plugin = compile(
        "tests/fixtures/plugin.c",
        "plugin.so",
        &["-fPIC", "-shared", "-L.", "-lpoints", "-Wl,-rpath,$ORIGIN"],
    );
    let mut search = SearchPathResolver::new();
    search.push_rpath().push_runpath();
    let linker = Linker::new().with_resolver(search);
    let mut context = LinkContext::for_process();
    let plugin = linker.run().load(&mut context, plugin)?;
    let module = context.module(plugin.root())?;
    let score = unsafe { module.get::<extern "C" fn() -> i32>("score") }?.unwrap();
    let addr = VmAddr::from_ptr(score.into_raw());
    let caller = context.address_at(addr).unwrap();
    let memory = module.memory();
    assert!(memory.host_ptr_range(caller.range.end, 1).is_none());
    let mut target = LinkContext::for_process();
    let imported = target.import(&context, plugin.root())?;
    assert!(module.ptr_eq(target.module(imported.id())?));

    // Holding the dependency open lets us inspect it after unloading the plugin.
    let points = linker.run().load(&mut context, points)?;
    assert_eq!(context.module_loader(points.root())?, Some(caller.owner));
    let plugin = plugin.release(&mut target).unwrap_err().acquisition;
    drop(plugin.release(&mut context)?);
    assert_eq!(context.module_loader(points.root())?, None);
    drop(points.release(&mut context)?);
    assert!(context.is_empty());

    let dependency = target.direct_deps(imported.id())?.next().unwrap();
    assert_eq!(target.module_loader(dependency)?, Some(imported.id()));
    let module = target.module(imported.id())?;
    let score = unsafe { module.get::<extern "C" fn() -> i32>("score") }?.unwrap();
    assert_eq!(score(), 42);
    let imported = context.pin(imported).unwrap_err().acquisition;
    drop(target.release(imported)?);
    assert!(target.is_empty());
    Ok(())
}

#[test]
fn interpreter_path() -> Result<()> {
    use elf_loader::{AddressSpaceId, Domain, Loader, Relocator};

    let path = compile(
        "tests/fixtures/interpreter.c",
        "interpreter.so",
        &["-fPIC", "-shared"],
    );
    let loader = Loader::new();
    let mut run = loader.run(Domain::native(AddressSpaceId::PROCESS));
    let scanned = run.scan(path.clone())?;
    assert_eq!(
        scanned.sections().len(),
        scanned.section_headers().unwrap().len()
    );
    let interp = scanned
        .sections()
        .find(|section| section.name() == b".interp")
        .unwrap();
    assert_eq!(scanned.section(interp.id()).unwrap().name(), b".interp");
    let mapped = run.load(path)?;
    assert_eq!(scanned.interp(), Some(b"/runtime/\xff".as_slice()));
    assert_eq!(mapped.interp(), scanned.interp());
    let from_scan = run.load_scanned(scanned)?;
    assert_eq!(from_scan.interp(), mapped.interp());

    let entry = mapped.entry();
    let loaded = Relocator::new().run(mapped).relocate()?;
    assert_eq!(loaded.into_dynamic().unwrap().entry(), entry);
    Ok(())
}

#[cfg(feature = "std")]
#[test]
fn load_scanned_static() -> Result<()> {
    use elf_loader::{
        AddressSpaceId, Domain, Loader,
        arch::NativeArch,
        image::RawElf,
        memory::RegionAccess,
        observer::{AfterLoadEvent, LoadObserver},
        tls::TlsResolver,
    };
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt};

    struct StaticEntries(Vec<usize>);
    impl LoadObserver for StaticEntries {
        fn on_after_load<R: RegionAccess, T: TlsResolver<NativeArch>>(
            &mut self,
            event: AfterLoadEvent<'_, (), NativeArch, R, T>,
        ) -> Result<()> {
            let AfterLoadEvent::Static(image) = event else {
                panic!("expected a static image");
            };
            self.0.push(image.entry());
            Ok(())
        }
    }

    let path = compile(
        "tests/fixtures/points.c",
        "points-static",
        &["-static", "-no-pie", "-Wl,-e,points"],
    );
    let loader = Loader::new();
    let mut observed = StaticEntries(Vec::new());
    let mut run = loader
        .run(Domain::native(AddressSpaceId::PROCESS))
        .with_observer(&mut observed);
    let scanned = run.scan(path.clone())?;
    let entry = scanned.ehdr().e_entry();
    std::fs::remove_file(OsStr::from_bytes(path.as_bytes())).unwrap();
    let RawElf::Static(image) = run.load_scanned(scanned)? else {
        panic!("expected a static image");
    };
    assert_eq!(image.entry(), entry);
    assert_eq!(observed.0, [entry]);
    Ok(())
}

#[cfg(feature = "std")]
#[test]
fn thread_local_counter() -> Result<()> {
    use elf_loader::{AddressSpaceId, Domain, Loader, Relocator, tls::DefaultTlsResolver};

    let path = compile(
        "benches/fixtures/tls.c",
        "counter.so",
        &["-fPIC", "-shared"],
    );
    let domain = Domain::native(AddressSpaceId::PROCESS).with_tls(DefaultTlsResolver::new())?;
    let raw = Loader::new().run(domain).load_dynamic(path)?;
    let counter = Relocator::new().run(raw).relocate()?;
    let increment = unsafe { counter.get::<extern "C" fn() -> u64>("tls_increment") }?.unwrap();

    assert_eq!(increment(), 8);
    std::thread::scope(|s| {
        s.spawn(|| assert_eq!(increment(), 8));
    });
    assert_eq!(increment(), 9);
    Ok(())
}

#[cfg(feature = "object")]
#[test]
fn link_objects() -> Result<()> {
    use elf_loader::{AddressSpaceId, Domain, Loader, Relocator};

    let domain = Domain::native(AddressSpaceId::PROCESS);
    let loader = Loader::new();
    let mut run = loader.run(domain);
    let points = compile("tests/fixtures/points.c", "points.o", &["-c"]);
    let points = Relocator::new().run(run.load_object(points)?).relocate()?;
    let plugin = compile("tests/fixtures/plugin.c", "plugin.o", &["-c"]);
    let plugin = Relocator::new()
        .run(run.load_object(plugin)?)
        .with_modules([&points])?
        .relocate()?;

    let score = unsafe { plugin.get::<extern "C" fn() -> i32>("score") }?.unwrap();
    assert_eq!(score(), 42);
    Ok(())
}

#[cfg(all(feature = "object", target_arch = "x86_64"))]
#[test]
fn object_symbols() -> Result<()> {
    use elf_loader::{AddressSpaceId, Domain, Loader, Relocator};

    let path = compile(
        "tests/fixtures/object_symbols.c",
        "symbols.o",
        &["-fPIC", "-c"],
    );
    let loader = Loader::new();
    let mut run = loader.run(Domain::native(AddressSpaceId::PROCESS));
    let object = Relocator::new().run(run.load_object(path)?).relocate()?;

    let answer = unsafe { object.get::<*const u8>("answer") }?.unwrap();
    let read_slot = unsafe { object.get::<extern "C" fn() -> i32>("read_slot") }?.unwrap();
    assert_eq!(answer.into_raw() as usize, 42);
    assert_eq!(read_slot(), 1234);
    Ok(())
}

#[test]
fn native_constructor_args() -> Result<()> {
    use core::{
        ffi::c_char,
        ptr,
        sync::atomic::{AtomicUsize, Ordering},
    };
    use elf_loader::{
        AddressSpaceId, Domain,
        runtime::{InitArgs, NativeCodeExecutor},
    };

    static CALLS: AtomicUsize = AtomicUsize::new(0);
    fn args() -> InitArgs {
        static mut ARGV: [*const c_char; 2] = [c"app".as_ptr(), ptr::null()];
        static mut ENVP: [*const c_char; 2] = [c"KEY=value".as_ptr(), ptr::null()];
        CALLS.fetch_add(1, Ordering::Relaxed);
        InitArgs {
            argc: 1,
            argv: (&raw const ARGV).cast(),
            envp: (&raw const ENVP).cast(),
        }
    }

    let path = compile(
        "tests/fixtures/init_args.c",
        "init_args.so",
        &["-shared", "-fPIC", "-Wl,-init,init,-fini,fini"],
    );
    // The fixture reads process-lifetime vectors and their static C strings.
    let executor = unsafe { NativeCodeExecutor::with_init_args(args) };
    let mut finalized = 0;
    let mut context = LinkContext::<()>::new(Domain::new(AddressSpaceId::PROCESS, executor));
    let loaded = Linker::new()
        .with_resolver(SearchPathResolver::new())
        .run()
        .load(&mut context, path)?;
    let module = context.module(loaded.root())?;
    module.initialize()?;
    let observe =
        unsafe { module.get::<unsafe extern "C" fn(*mut i32) -> i32>("observe") }?.unwrap();
    assert_eq!(unsafe { observe(&mut finalized) }, 3);
    module.finalize()?;
    assert_eq!(finalized, 213);
    module.finalize()?;
    drop(loaded.release(&mut context)?);
    assert_eq!(finalized, 213);
    assert_eq!(CALLS.load(Ordering::Relaxed), 2);
    Ok(())
}
