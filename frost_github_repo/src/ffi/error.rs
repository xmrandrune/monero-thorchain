//! FFI error codes

pub const FFI_OK: i32 = 0;
pub const FFI_ERR_NULL_PTR: i32 = -1;
pub const FFI_ERR_INVALID_LEN: i32 = -2;
pub const FFI_ERR_INVALID_DATA: i32 = -3;
pub const FFI_ERR_BUFFER_TOO_SMALL: i32 = -4;
pub const FFI_ERR_HANDLE_NOT_FOUND: i32 = -5;
pub const FFI_ERR_CRYPTO_FAILED: i32 = -6;
pub const FFI_ERR_DUPLICATE_PARTICIPANT: i32 = -7;
pub const FFI_ERR_THRESHOLD_NOT_MET: i32 = -8;
