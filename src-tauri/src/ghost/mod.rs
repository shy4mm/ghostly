//! GhostCluely OS-level stealth architecture.
//!
//! Phase 1: native logic is already Rust (`opencluely_lib` builds as a DLL);
//! settings/resources can be embedded in a `GhostBundle` and encrypted.
//! Phase 2: `pe` + `loader` implement a custom PE parser and reflective manual mapper.
//! Phase 3: `injector` implements trusted-host selection and process hollowing.
//! Phase 4: `kernel` manages the DKOM driver bundled in `src-tauri/ghost-kernel`.
//! Phase 5: `poly` implements the polymorphic x64 stub/encryption engine.

pub mod bundle;
pub mod commands;
pub mod error;
pub mod injector;
pub mod kernel;
pub mod loader;
pub mod pe;
pub mod poly;
pub mod vault;

pub use error::GhostError;
