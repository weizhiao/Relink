use elf_loader::{
    AddressSpaceId, Domain, Loader, Relocator, Result,
    arch::x86::X86Arch,
    elf::write::{DsoBuilder, DsoExport},
    image::LoadedElf,
    input::ElfBinary,
    os::AllocMmap,
    runtime::NativeCodeExecutor,
};

#[cfg(all(target_os = "linux", any(feature = "std", feature = "use-syscall")))]
mod fixtures;

#[cfg(all(target_os = "linux", any(feature = "std", feature = "use-syscall")))]
mod host {
    use super::fixtures::compile;
    use elf_loader::{
        Error, LinkContext, Linker, Result,
        error::LinkerError,
        image::{Module, SyntheticModule, SyntheticSymbol},
        input::{Path, PathBuf},
        linker::{
            ExternalModule, KeyResolver, ModuleSpec, ResolveInput, ResolveRequest, ResolvedKey,
            SearchPathResolver,
        },
    };

    struct HostImports {
        host: ExternalModule,
        fallback: SearchPathResolver,
    }

    impl KeyResolver for HostImports {
        type Root = PathBuf;

        fn root_key<'a>(&self, root: &'a PathBuf) -> &'a [u8] {
            root.as_bytes()
        }

        fn resolve<'cfg>(
            &'cfg self,
            req: ResolveRequest<'_, PathBuf>,
        ) -> Result<ResolvedKey<'cfg>> {
            match req.input() {
                ResolveInput::Dependency {
                    needed: b"libpoints.so",
                } => Ok(ResolvedKey::module(self.host.clone(), []).with_aliases(["host-points"])),
                _ => self.fallback.resolve(req),
            }
        }
    }

    #[test]
    fn synthetic_dependency() -> Result<()> {
        compile(
            "tests/fixtures/points.c",
            "libpoints.so",
            &["-shared", "-fPIC"],
        );
        let path = compile(
            "tests/fixtures/host_plugin.c",
            "host_plugin.so",
            &["-shared", "-fPIC", "-L.", "-lpoints"],
        );
        let mut context = LinkContext::for_process();
        let linker = Linker::new();
        let error = unsafe { linker.run().load(&mut context, path.clone()) }.unwrap_err();
        assert!(matches!(
            error,
            Error::Linker(LinkerError::UnresolvedDependency(_))
        ));
        assert!(context.is_empty());

        extern "C" fn points() -> i32 {
            2
        }
        let base = |value: &'static i32| {
            SyntheticSymbol::object(
                c"base_points",
                std::ptr::from_ref(value).cast(),
                size_of::<i32>(),
            )
        };
        let search = context.search_paths_mut().module_search(
            Path::new("/host/points.so").try_into().unwrap(),
            Some(b"libpoints.so.1"),
            None,
            None,
        );
        let host = SyntheticModule::new(
            context.domain(),
            "libpoints.so",
            [
                base(&40).with_version("V2", true),
                base(&10).with_version("V1", false),
                SyntheticSymbol::function(c"points", points as *const ()),
            ],
        );
        assert_eq!(host.search().name(), b"libpoints.so");
        let host = ExternalModule::from(host.with_search(search));
        assert_eq!(host.search().name(), b"points.so");

        let mut other = LinkContext::for_process();
        let shared = other.insert(ModuleSpec::new("host", host.clone()))?;
        let linker = Linker::new().with_resolver(HostImports {
            host,
            fallback: SearchPathResolver::new(),
        });
        let plugin = unsafe { linker.run().load(&mut context, path) }?.lease;
        assert!(context.module_id(b"").is_none());
        let points = context.module_id("libpoints.so.1").unwrap();
        assert_eq!(context.module_id("libpoints.so"), Some(points));
        #[cfg(feature = "version")]
        {
            let old = unsafe {
                context
                    .module(points)?
                    .get_version::<*const i32>("base_points", "V1")
            }?
            .unwrap();
            assert_eq!(unsafe { **old }, 10);
        }
        assert_eq!(
            linker
                .run()
                .resolve_committed(&context, "host-points".into())?,
            Some(points)
        );
        assert!(
            context
                .module(points)?
                .ptr_eq(other.module(shared.id())?.as_module())
        );
        let module = context.module(plugin.id())?;
        let score = unsafe { module.require::<extern "C" fn() -> i32>("score") }?;
        assert_eq!(score(), 42);

        context.release(plugin)?;
        assert!(context.is_empty());
        assert!(other.module(shared.id())?.state().is_initialized());
        other.release(shared)?;
        Ok(())
    }
}

#[test]
fn candidate_path_expansion() -> Result<()> {
    use elf_loader::{image::SearchPathPool, input::Path, linker::SearchPathResolver};

    let mut pool = SearchPathPool::new();
    pool.set_lib("lib64");
    let owner = pool.module_search(
        Path::new("/app/plugin.so").try_into().unwrap(),
        None,
        None,
        None,
    );
    let mut resolver = SearchPathResolver::new().with_opener(|path| {
        assert_eq!(path.as_bytes(), b"/app/lib64/lib64.so");
        Ok(Box::new(ElfBinary::new("lib64.so", &[])))
    });
    resolver.push_search_dir_provider(|request, dirs| {
        assert_eq!(request.requested().as_bytes(), b"lib64.so");
        assert!(request.expand("$PLATFORM").is_none());
        dirs.extend(request.expand("$ORIGIN/$LIB"));
        Ok(())
    });
    resolver.open_file("$LIB.so", Some(&owner), &pool, &|_| Ok(()))?;
    resolver.open_file("$ORIGIN/$LIB/$LIB.so", Some(&owner), &pool, &|_| Ok(()))?;
    Ok(())
}

#[test]
fn generated_elf32() -> Result<()> {
    let mut builder = DsoBuilder::<X86Arch>::new("settings.so").with_text(*b"v1.2");
    builder.add_export(DsoExport::object("revision", 1, 3));
    let image = builder.build()?;
    let domain = Domain::new(AddressSpaceId::PROCESS, NativeCodeExecutor::default());
    let raw = Loader::new()
        .with_arch::<X86Arch>()
        .with_mmap(AllocMmap::new())
        .run(domain)
        .load(ElfBinary::new(image.soname, &image.bytes))?;
    let LoadedElf::Dynamic(library) = unsafe { Relocator::new().run(raw).relocate() }? else {
        panic!("expected a dynamic image");
    };
    assert!(unsafe { library.get::<*const u8>("absent") }?.is_none());
    let error = unsafe { library.require::<*const u8>("absent") }
        .err()
        .unwrap();
    assert!(error.to_string().contains("absent"));
    let revision = unsafe { library.require::<*const [u8; 3]>("revision") }?;
    assert_eq!(unsafe { &**revision }, b"1.2");
    Ok(())
}

#[test]
fn generated_riscv_flags() -> Result<()> {
    use elf_loader::{
        arch::{riscv32::RiscV32Arch, riscv64::RiscV64Arch},
        elf::abi::{EF_RISCV_FLOAT_ABI_DOUBLE, EF_RISCV_FLOAT_ABI_SOFT},
        relocation::RelocationArch,
    };

    fn check<Arch: RelocationArch>() -> Result<()> {
        let loader = Loader::new()
            .with_arch::<Arch>()
            .with_mmap(AllocMmap::new());
        let run = loader.run(Domain::new(
            AddressSpaceId::PROCESS,
            NativeCodeExecutor::default(),
        ));
        let flags = |builder: &DsoBuilder<Arch>| -> Result<u32> {
            let image = builder.build()?;
            Ok(run
                .read_ehdr(&ElfBinary::new(image.soname, &image.bytes))?
                .e_flags())
        };
        let builder = DsoBuilder::<Arch>::new("flags.so").with_text([0]);
        let default = flags(&builder)?;
        if Arch::SUPPORTS_NATIVE_RUNTIME {
            // The native loader must still reject a conflicting floating-point ABI.
            assert!(flags(&builder.with_e_flags(default ^ EF_RISCV_FLOAT_ABI_DOUBLE)).is_err());
        } else {
            assert_eq!(default, EF_RISCV_FLOAT_ABI_SOFT);
            assert_eq!(
                flags(&builder.with_e_flags(EF_RISCV_FLOAT_ABI_DOUBLE))?,
                EF_RISCV_FLOAT_ABI_DOUBLE
            );
        }
        Ok(())
    }
    check::<RiscV32Arch>()?;
    check::<RiscV64Arch>()
}

#[test]
fn borrowed_resolver_and_non_clone_binder() -> Result<()> {
    use elf_loader::{
        LinkContext, Linker,
        arch::NativeArch,
        lazy::{LazyBinder, LazyRuntime, LazySetup},
        linker::{KeyResolver, ResolveRequest, ResolvedKey},
    };

    struct Embedded(Vec<u8>);
    impl KeyResolver for Embedded {
        type Root = &'static str;

        fn root_key<'a>(&self, name: &'a Self::Root) -> &'a [u8] {
            name.as_bytes()
        }

        fn resolve<'a>(&'a self, _: ResolveRequest<'_, Self::Root>) -> Result<ResolvedKey<'a>> {
            let source = elf_loader::input::ModuleSourceId::opaque(1, 1);
            ResolvedKey::load(ElfBinary::new("embedded.so", &self.0).with_source_id(source))
        }
    }
    struct NoPlt;
    impl LazyBinder<NativeArch> for NoPlt {
        fn prepare(&self, _: LazyRuntime<'_, NativeArch>) -> Result<Option<LazySetup>> {
            panic!("an image without PLT entries needs no default binder setup")
        }
    }

    let image = DsoBuilder::<NativeArch>::new("embedded.so")
        .with_text([0])
        .build()?;
    let linker = Linker::new()
        .map_loader(|loader| loader.with_mmap(AllocMmap::new()))
        .with_resolver(Embedded(image.bytes))
        .map_relocator(|r| r.with_lazy_binder(NoPlt));
    let mut context = LinkContext::for_process();
    let lease = unsafe { linker.run().load(&mut context, "embedded.so") }?.lease;
    assert_eq!(
        linker.run().resolve_committed(&context, "alias.so")?,
        Some(lease.id())
    );
    assert_eq!(context.module_id("alias.so"), None);
    let other = LinkContext::for_process();
    let foreign = linker.run().with_caller(lease.id());
    assert!(foreign.resolve_committed(&other, "embedded.so").is_err());
    let alias = unsafe { linker.run().load(&mut context, "alias.so") }?;
    assert_eq!(context.module_id("alias.so"), Some(lease.id()));
    assert_eq!(alias.lease.id(), lease.id());
    let module = context.module(alias.lease.id())?;
    assert_eq!(module.key().as_bytes(), b"embedded.so");
    assert!(module.loader().is_none());
    assert!(alias.modules.is_empty());
    context.release(alias.lease)?;
    drop(linker);
    assert_eq!(context.module_id("embedded.so"), Some(lease.id()));
    context.release(lease)?;
    assert!(context.is_empty());
    Ok(())
}

#[test]
fn deferred_release_retains_metadata_until_finalization() -> Result<()> {
    use elf_loader::{LinkContext, image::SyntheticModule, linker::ModuleSpec};
    use std::sync::Mutex;

    let lock = Mutex::new(42);
    let mut context = LinkContext::new(Domain::native(AddressSpaceId::PROCESS));
    let module = SyntheticModule::new(context.domain(), "host", []);
    let lease = context.insert(ModuleSpec::with_meta("host", module, lock.lock().unwrap()))?;
    assert_eq!(**context.module(lease.id())?.meta(), 42);
    // SAFETY: this is the only batch and the context outlives it.
    let pending = unsafe { context.release_deferred(lease)? };
    assert!(context.is_empty());
    assert!(lock.try_lock().is_err());
    drop(pending);
    assert!(lock.try_lock().is_ok());
    Ok(())
}

#[test]
fn global_visibility_follows_module_lifetime() -> Result<()> {
    use elf_loader::{
        LinkContext,
        image::{Module, SyntheticModule},
        linker::ModuleSpec,
    };

    let mut context = LinkContext::for_process();
    let provider = SyntheticModule::new(context.domain(), "provider", []);
    let root = SyntheticModule::new(context.domain(), "root", []);
    let dep = provider.state().instance_id();
    // Reject a missing dependency without publishing a partial batch.
    let invalid = SyntheticModule::new(context.domain(), "invalid", []);
    assert!(
        context
            .insert(ModuleSpec::new("invalid", invalid).dependencies([dep]))
            .is_err()
    );
    assert!(context.is_empty());
    let [root, provider] = context
        .insert_batch([
            ModuleSpec::new("root", root).dependencies([dep]),
            ModuleSpec::new("provider", provider),
        ])?
        .into_vec()
        .try_into()
        .unwrap();
    context.extend_global(&[root.id(), root.id()])?;
    let snapshot = context.global_scope().modules();
    context.promote_global(root.id())?;
    assert_eq!(snapshot.len(), 1);
    let global = context.global_scope().modules();
    assert_eq!(global.len(), 2);
    assert_eq!(global[0].search().name(), b"root");
    assert_eq!(global[1].search().name(), b"provider");

    let stale = root.id();
    context.release(provider)?;
    context.release(root)?;
    assert!(!context.contains_module(stale));
    assert!(context.global_scope().modules().is_empty());
    let new = SyntheticModule::new(context.domain(), "new", []);
    let lease = context.insert(ModuleSpec::new("new", new))?;
    assert_ne!(lease.id(), stale);
    assert!(context.module(stale).is_err());
    assert!(context.extend_global(&[lease.id(), stale]).is_err());
    assert!(context.global_scope().modules().is_empty());
    context.promote_global(lease.id())?;
    assert_eq!(context.global_scope().modules().len(), 1);
    context.release(lease)?;
    Ok(())
}
