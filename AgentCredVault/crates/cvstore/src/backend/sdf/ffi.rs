//! Minimal SDF ABI declarations copied from the vendor header.

use std::ffi::c_void;

pub(super) type SdfHandle = *mut c_void;

pub(super) const SDR_OK: i32 = 0;
pub(super) const SDF_SM4: u32 = 0x0000_0003;
pub(super) const SGD_SM4_CBC: u32 = 0x0000_0402;
pub(super) const SGD_SM3_MAC: u32 = 0x0010_0001;

pub(super) const IV_LENGTH: usize = 16;
pub(super) const MAC_LENGTH: usize = 32;
pub(super) const MAX_KEYS: u32 = 2048;

pub(super) type OpenDevice = unsafe extern "C" fn(*mut SdfHandle) -> i32;
pub(super) type CloseDevice = unsafe extern "C" fn(SdfHandle) -> i32;
pub(super) type OpenSession = unsafe extern "C" fn(SdfHandle, *mut SdfHandle) -> i32;
pub(super) type CloseSession = unsafe extern "C" fn(SdfHandle) -> i32;

pub(super) type GetKekAccessRight = unsafe extern "C" fn(SdfHandle, u32, *const u8, u32) -> i32;
pub(super) type ReleaseKekAccessRight = unsafe extern "C" fn(SdfHandle, u32) -> i32;

pub(super) type GenerateKeyWithKek =
    unsafe extern "C" fn(SdfHandle, u32, u32, u32, *mut u8, *mut u32, *mut SdfHandle) -> i32;

pub(super) type ImportKeyWithKek =
    unsafe extern "C" fn(SdfHandle, u32, u32, *const u8, u32, *mut SdfHandle) -> i32;

pub(super) type DestroyKey = unsafe extern "C" fn(SdfHandle, SdfHandle) -> i32;

pub(super) type GenerateRandom = unsafe extern "C" fn(SdfHandle, u32, *mut u8) -> i32;

pub(super) type Encrypt = unsafe extern "C" fn(
    SdfHandle,
    SdfHandle,
    u32,
    *const u8,
    *const u8,
    u32,
    *mut u8,
    *mut u32,
) -> i32;

pub(super) type Decrypt = unsafe extern "C" fn(
    SdfHandle,
    SdfHandle,
    u32,
    *const u8,
    *const u8,
    u32,
    *mut u8,
    *mut u32,
) -> i32;

pub(super) type CalculateMac = unsafe extern "C" fn(
    SdfHandle,
    SdfHandle,
    u32,
    *const u8,
    *const u8,
    u32,
    *mut u8,
    *mut u32,
) -> i32;
