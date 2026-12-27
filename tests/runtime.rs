#![cfg(all(target_os = "linux", any(feature = "std", feature = "use-syscall")))]

mod fixtures;

use elf_loader::{
    LinkContext, Linker, Result,
    linker::{LoadResult, SearchPathResolver},
    memory::VmAddr,
};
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
    let mut target = LinkContext::for_process();
    let LoadResult {
        lease: independent,
        modules,
    } = unsafe { linker.run().load(&mut target, plugin.clone()) }?;
    let plugin = unsafe { linker.run().load(&mut context, plugin) }?;
    assert_eq!(plugin.modules.len(), 2);
    let plugin = plugin.lease;
    let module = context.module(plugin.id())?;
    let score = unsafe { module.require::<extern "C" fn() -> i32>("score") }?;
    let addr = VmAddr::from_ptr(score.into_raw());
    let caller = context.address_at(addr).unwrap();
    let memory = module.memory();
    assert!(memory.host_ptr_range(caller.range.end, 1).is_none());
    assert!(!module.ptr_eq(target.module(independent.id())?.as_module()));

    // Holding the dependency open lets us inspect it after unloading the plugin.
    let points = unsafe { linker.run().load(&mut context, points) }?.lease;
    assert_eq!(context.module(points.id())?.loader(), Some(caller.owner));
    let plugin = target.release(plugin).unwrap_err().acquisition;
    let snapshot = context.load_group(plugin.id())?;
    let symbol = unsafe {
        context
            .module(points.id())?
            .get::<extern "C" fn() -> i32>("points")
    }?
    .unwrap();
    let points_addr = VmAddr::from_ptr(symbol.into_raw());
    let addresses = context.address_index();
    context.release(plugin)?;
    assert!(context.address_at(addr).is_none());
    assert_eq!(context.address_at(points_addr).unwrap().owner, points.id());
    assert_eq!(addresses.find(addr), Some(caller));
    assert!(!snapshot[0].state().is_initialized());
    assert_eq!(context.module(points.id())?.loader(), None);
    assert!(snapshot[1].state().is_initialized());
    context.release(points)?;
    assert!(context.address_at(points_addr).is_none());
    assert!(context.is_empty());
    assert!(!snapshot[1].state().is_initialized());

    let dependency = target
        .module(independent.id())?
        .direct_deps()
        .next()
        .unwrap();
    assert_eq!(target.module(dependency)?.loader(), Some(independent.id()));
    let module = target.module(independent.id())?;
    let score = unsafe { module.require::<extern "C" fn() -> i32>("score") }?;
    assert_eq!(score(), 42);
    let lease = context.pin(independent).unwrap_err().acquisition;
    assert!(modules.contains(&dependency));
    let snapshot = target.load_group(lease.id())?;
    let points = target.acquire(dependency)?;
    // SAFETY: the context outlives both batches. Declare the provider first
    // so unwinding also drops the plugin before its provider.
    let provider;
    let plugin = unsafe { target.release_deferred(lease)? };
    provider = unsafe { target.release_deferred(points)? };
    assert!(target.is_empty());
    assert!(snapshot[0].state().is_initialized());
    assert!(snapshot[1].state().is_initialized());
    drop(plugin);
    assert!(!snapshot[0].state().is_initialized());
    assert!(snapshot[1].state().is_initialized());
    drop(provider);
    assert!(!snapshot[1].state().is_initialized());
    Ok(())
}

#[test]
fn cyclic_dependencies() -> Result<()> {
    // Link B against a placeholder, then replace A with an image that needs B.
    let src = "tests/fixtures/points.c";
    compile(src, "libcycle_a.so", &["-shared", "-fPIC"]);
    compile(
        src,
        "libcycle_b.so",
        &["-shared", "-fPIC", "-L.", "-Wl,--no-as-needed", "-lcycle_a"],
    );
    let path = compile(
        src,
        "libcycle_a.so",
        &[
            "-shared",
            "-fPIC",
            "-L.",
            "-Wl,--no-as-needed",
            "-lcycle_b",
            "-Wl,-soname,libcycle_a.so",
            "-Wl,-rpath,$ORIGIN",
        ],
    );

    let mut search = SearchPathResolver::new();
    search.push_rpath().push_runpath();
    let mut context = LinkContext::for_process();
    let load = unsafe {
        Linker::new()
            .with_resolver(search)
            .run()
            .load(&mut context, path)
    }?;
    let root = load.lease.id();
    let dep = context.module_id("libcycle_b.so").unwrap();
    assert_eq!(*load.modules, [dep, root]);
    assert!(context.module(root)?.direct_deps().eq([dep]));
    assert!(context.module(dep)?.direct_deps().eq([root]));
    context.release(load.lease)?;
    assert!(context.is_empty());
    Ok(())
}

#[test]
fn external_image_sharing() -> Result<()> {
    use elf_loader::{
        Loader, Relocator,
        image::{LoadedCore, ModuleHandle},
        linker::{ExternalModule, ModuleSpec},
    };

    let path = compile(
        "tests/fixtures/points.c",
        "external.so",
        &["-shared", "-fPIC"],
    );
    let mut a = LinkContext::for_process();
    let loader = Loader::new();
    let mut loader = loader.run(a.domain().clone());
    let raw = loader.load_dynamic(path.clone())?;
    let handle = ModuleHandle::from(&*raw);
    let linked = unsafe {
        Linker::new()
            .run()
            .load_mapped(&mut a, "points".into(), raw)
    }?;
    assert_eq!(a.module_id_for(&*handle), Some(linked.lease.id()));
    assert!(handle.state().is_initialized());
    drop(a);
    assert!(!handle.state().is_initialized());

    let mut a = LinkContext::for_process();
    let mut b = LinkContext::for_process();
    let loaded = unsafe { Relocator::new().run(loader.load_dynamic(path)?).relocate() }?;
    let weak = loaded.downgrade();
    let external = ExternalModule::try_from(loaded)?;
    assert!(external.downcast_ref::<LoadedCore>().is_some());
    let first = a.insert(ModuleSpec::new("points", external.clone()))?;
    let second = b.insert(ModuleSpec::new("points", external.clone()))?;
    assert!(
        a.module(first.id())?
            .ptr_eq(b.module(second.id())?.as_module())
    );
    a.release(first)?;
    let module = b.module(second.id())?;
    assert!(module.state().is_initialized());
    let points = unsafe { module.require::<extern "C" fn() -> i32>("points") }?;
    assert_eq!(points(), 40);
    drop(b);
    assert!(external.state().is_initialized());
    assert!(weak.upgrade().is_some());
    drop(external);
    assert!(weak.upgrade().is_none());
    Ok(())
}

#[test]
fn interpreter_path() -> Result<()> {
    use elf_loader::{AddressSpaceId, Domain, Loader, Relocator, image::LoadedElf};

    let path = compile(
        "tests/fixtures/interpreter.c",
        "interpreter.so",
        &["-fPIC", "-shared", "-Wl,-e,0"],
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
    assert_eq!(scanned.ehdr().e_entry(), 0);
    let from_scan = run.load_scanned(scanned)?;
    assert_eq!(from_scan.interp(), mapped.interp());

    assert_eq!(mapped.entry(), None);
    assert_eq!(from_scan.entry(), None);
    let LoadedElf::Dynamic(loaded) = unsafe { Relocator::new().run(mapped).relocate() }? else {
        panic!("expected a dynamic image");
    };
    assert_eq!(loaded.entry(), None);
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

    struct StaticEntries(Vec<Option<VmAddr>>);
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
    let entry = VmAddr::new(scanned.ehdr().e_entry());
    std::fs::remove_file(OsStr::from_bytes(path.as_bytes())).unwrap();
    let RawElf::Static(image) = run.load_scanned(scanned)? else {
        panic!("expected a static image");
    };
    assert_eq!(image.entry(), Some(entry));
    assert_eq!(observed.0, [Some(entry)]);
    assert_lazy_unsupported(unsafe {
        elf_loader::Relocator::new()
            .run(RawElf::Static(image))
            .with_binding(elf_loader::relocation::BindingMode::Lazy)
            .relocate()
    });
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
    let counter = unsafe { Relocator::new().run(raw).relocate() }?;
    let increment = unsafe { counter.require::<extern "C" fn() -> u64>("tls_increment") }?;

    assert_eq!(increment(), 8);
    std::thread::scope(|s| {
        s.spawn(|| assert_eq!(increment(), 8));
    });
    assert_eq!(increment(), 9);
    Ok(())
}

#[cfg(any(feature = "std", feature = "object"))]
fn assert_lazy_unsupported<T>(result: Result<T>) {
    use elf_loader::{
        Error,
        error::{LazyBindingError, RelocationError},
    };
    assert!(matches!(
        result,
        Err(Error::Relocation(RelocationError::LazyBinding(
            LazyBindingError::Unsupported
        )))
    ));
}

#[cfg(feature = "object")]
#[test]
fn link_objects() -> Result<()> {
    use elf_loader::{AddressSpaceId, Domain, Loader, Relocator};

    let domain = Domain::native(AddressSpaceId::PROCESS);
    let loader = Loader::new();
    let mut run = loader.run(domain);
    let points = compile("tests/fixtures/points.c", "points.o", &["-c"]);
    assert_lazy_unsupported(unsafe {
        Relocator::new()
            .run(run.load_object(points.clone())?)
            .with_binding(elf_loader::relocation::BindingMode::Lazy)
            .relocate()
    });
    let points = unsafe { Relocator::new().run(run.load_object(points)?).relocate() }?;
    let plugin = compile("tests/fixtures/plugin.c", "plugin.o", &["-c"]);
    let plugin = unsafe {
        Relocator::new()
            .run(run.load_object(plugin)?)
            .with_modules([&points])?
            .relocate()
    }?;

    let score = unsafe { plugin.require::<extern "C" fn() -> i32>("score") }?;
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
    let object = unsafe { Relocator::new().run(run.load_object(path)?).relocate() }?;

    let answer = unsafe { object.require::<*const u8>("answer") }?;
    let read_slot = unsafe { object.require::<extern "C" fn() -> i32>("read_slot") }?;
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
    let lease = unsafe { Linker::new().run().load(&mut context, path) }?.lease;
    let module = context.module(lease.id())?;
    assert!(module.state().is_initialized());
    let observe = unsafe { module.require::<unsafe extern "C" fn(*mut i32) -> i32>("observe") }?;
    assert_eq!(unsafe { observe(&mut finalized) }, 3);
    // An outstanding snapshot keeps the allocation alive, but not the finalizer.
    let snapshot = context.load_group(lease.id())?;
    // SAFETY: the context outlives the only batch and no other unload can run.
    let context = std::sync::Mutex::new(context);
    let pending = {
        let mut guard = context.lock().unwrap();
        unsafe { guard.release_deferred(lease)? }
    };
    assert!(context.try_lock().unwrap().is_empty());
    assert_eq!(finalized, 0);
    drop(pending);
    assert_eq!(finalized, 213);
    assert!(!snapshot[0].state().is_initialized());
    drop(snapshot);
    assert_eq!(finalized, 213);
    assert_eq!(CALLS.load(Ordering::Relaxed), 2);
    Ok(())
}
