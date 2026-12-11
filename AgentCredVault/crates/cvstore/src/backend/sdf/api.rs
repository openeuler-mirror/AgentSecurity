//! Runtime `dlopen`/`dlsym` loader for `libsdf.so`.

use std::ffi::{c_char, c_void, CStr};
use std::io;
use std::sync::Arc;

use super::ffi::*;

pub(super) struct SdfApi {
    lib: *mut c_void,
    pub(super) open_device: OpenDevice,
    pub(super) close_device: CloseDevice,
    pub(super) open_session: OpenSession,
    pub(super) close_session: CloseSession,
    pub(super) get_kek_access_right: GetKekAccessRight,
    pub(super) release_kek_access_right: ReleaseKekAccessRight,
    pub(super) generate_key_with_kek: GenerateKeyWithKek,
    pub(super) import_key_with_kek: ImportKeyWithKek,
    pub(super) destroy_key: DestroyKey,
    pub(super) generate_random: GenerateRandom,
    pub(super) encrypt: Encrypt,
    pub(super) decrypt: Decrypt,
    pub(super) calculate_mac: CalculateMac,
}

// The handle is only used for dlclose; the function pointers are immutable.
unsafe impl Send for SdfApi {}
unsafe impl Sync for SdfApi {}

impl SdfApi {
    pub(super) fn load(path: &str) -> io::Result<Arc<SdfApi>> {
        let c_path = std::ffi::CString::new(path).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "library path contains NUL")
        })?;
        let lib = unsafe { libc::dlopen(c_path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        if lib.is_null() {
            return Err(io::Error::other(dl_error()));
        }

        let result = unsafe {
            (|| -> io::Result<SdfApi> {
                Ok(SdfApi {
                    lib,
                    open_device: symbol(lib, b"SDF_OpenDevice\0")?,
                    close_device: symbol(lib, b"SDF_CloseDevice\0")?,
                    open_session: symbol(lib, b"SDF_OpenSession\0")?,
                    close_session: symbol(lib, b"SDF_CloseSession\0")?,
                    get_kek_access_right: symbol(lib, b"SDF_GetKEKAccessRight\0")?,
                    release_kek_access_right: symbol(lib, b"SDF_ReleaseKEKAccessRight\0")?,
                    generate_key_with_kek: symbol(lib, b"SDF_GenerateKeyWithKEK\0")?,
                    import_key_with_kek: symbol(lib, b"SDF_ImportKeyWithKEK\0")?,
                    destroy_key: symbol(lib, b"SDF_DestroyKey\0")?,
                    generate_random: symbol(lib, b"SDF_GenerateRandom\0")?,
                    encrypt: symbol(lib, b"SDF_Encrypt\0")?,
                    decrypt: symbol(lib, b"SDF_Decrypt\0")?,
                    calculate_mac: symbol(lib, b"SDF_CalculateMAC\0")?,
                })
            })()
        };
        match result {
            Ok(api) => Ok(Arc::new(api)),
            Err(e) => {
                unsafe {
                    libc::dlclose(lib);
                }
                Err(e)
            }
        }
    }
}

impl Drop for SdfApi {
    fn drop(&mut self) {
        unsafe {
            libc::dlclose(self.lib);
        }
    }
}

unsafe fn symbol<T: Copy>(lib: *mut c_void, name: &[u8]) -> io::Result<T> {
    let ptr = libc::dlsym(lib, name.as_ptr() as *const c_char);
    if ptr.is_null() {
        return Err(io::Error::other(format!(
            "missing symbol {}: {}",
            String::from_utf8_lossy(&name[..name.len().saturating_sub(1)]),
            dl_error()
        )));
    }
    Ok(std::mem::transmute_copy(&ptr))
}

fn dl_error() -> String {
    unsafe {
        let err = libc::dlerror();
        if err.is_null() {
            "unknown dynamic loader error".to_string()
        } else {
            CStr::from_ptr(err).to_string_lossy().into_owned()
        }
    }
}
