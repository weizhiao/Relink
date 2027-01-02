//! TLS registration and per-thread storage.
//!
//! Use `DefaultTlsResolver` on hosts with a native backend, or implement [`TlsResolver`]
//! for a custom runtime. [`TlsProvider`] supplies storage, including existing host TLS.
//!
//! [`TlsRegistration`] owns a registry entry and unregisters it on drop.
//! [`TlsModule`] is borrowed metadata; [`TlsTemplate`] owns initialization bytes
//! independently of the ELF image.
//!
//! ## Platform Support and Thread Cleanup
//!
//! All default-resolver registrations require `std` on Linux/Android, including
//! static TLS and custom providers. Other environments must supply a [`TlsResolver`]
//! with their own thread lifecycle. Static and external addresses are cached without
//! taking ownership of their blocks.
//! On Linux/Android, managed blocks are reclaimed in the second pthread destructor
//! round; resolving TLS through the default resolver after reclamation is unsupported.
//!
//! ## Reentrant Access
//!
//! Recursive creation of managed dynamic TLS from allocator callbacks is not
//! supported. Existing DTV updates temporarily make managed queries unavailable
//! (`None` or an error); ELF TLS access cannot report this failure and must not
//! be used from such callbacks.
//!
//! ## Pointer Lifetimes
//!
//! `DefaultTlsResolver::get_ptr_if_allocated` does not allocate a TLS block.
//! With `std`, the lookup may initialize standard-library thread-local caches.
//! Returned pointers are valid only for the corresponding thread and module lifetime.

mod defs;
mod dtv;
#[cfg(relink_native)]
mod manager;
mod module;
mod registry;
mod relocation;
mod traits;

pub(crate) use defs::TLS_GET_ADDR_SYMBOL;
pub(crate) use module::ImageTlsState;

pub use defs::{
    TlsBinding, TlsDescBinding, TlsDescRequest, TlsDescSetup, TlsIndex, TlsInfo, TlsModuleId,
    TlsRequest, TlsTemplate, TlsTpOffset,
};
pub use dtv::{DtvLookup, ThreadDtv};
#[cfg(relink_native)]
pub use manager::DefaultTlsResolver;
#[cfg(target_arch = "x86")]
pub(crate) use manager::i386_tls_entry;
pub use module::{TlsModule, TlsRegistration};
pub use registry::{TlsContext, TlsOwner, TlsRegistry, TlsRegistryEntry};
#[cfg(target_arch = "xtensa")]
pub(crate) use traits::DynamicArg;
pub use traits::{TlsProvider, TlsResolver};
