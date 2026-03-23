//! FFI layer for Go integration
//!
//! All public functions use `#[no_mangle] pub unsafe extern "C"` with byte arrays
//! at the boundary. Internal types (Scalar, EdwardsPoint) stay Rust-only.
//!
//! ## Conventions
//! - All scalars/points are 32 bytes (compressed Edwards Y for points)
//! - Variable-length data uses length-prefixed format: [len: u32 LE][data]
//! - Opaque handles (u64) for stateful objects (DKG state, nonce secrets)
//! - Return value: i32 (0 = success, negative = error code)
//! - Output buffers: caller provides buffer + length pointer

pub mod error;
pub mod handles;
pub mod dkg;
pub mod key_image;
pub mod clsag;

pub use error::*;
