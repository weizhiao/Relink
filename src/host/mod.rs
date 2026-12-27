//! Import libraries managed by the native loader into a Relink scope.
//!
//! Requires `std` on Linux with glibc or dynamically linked musl, or Android API 30+.
//! Imports retain the native handle and expose global and weak functions, objects
//! and TLS symbols. The `version` feature also exposes GNU symbol versions.
//! On Linux, programs that interpose libdl can use `HostApi::discover` during startup to find
//! the original entry points before calling [`HostApi::open`].
//! Libraries are opened locally and are never added to a Relink scope implicitly.
//!
//! ```no_run
//! use elf_loader::{AddressSpaceId, Domain, Result, host};
//! use elf_loader::tls::DefaultTlsResolver;
//!
//! # fn main() -> Result<()> {
//! let domain = Domain::native(AddressSpaceId::PROCESS)
//!     .with_tls(DefaultTlsResolver::new())?;
//! // SAFETY: The path names a trusted library for this process's native loader.
//! let module = unsafe { host::HostApi::default().open(&domain, "/path/to/libhost.so")? };
//! // Pass `module` to RelocatorRun::with_modules or insert it in a LinkContext.
//! # Ok(())
//! # }
//! ```

mod api;
mod elf;
mod error;
mod library;
mod memory;
mod module;
#[cfg_attr(target_os = "android", path = "android.rs")]
mod native;
mod tls;

pub use api::HostApi;
pub use error::HostError;
pub use module::HostModule;
