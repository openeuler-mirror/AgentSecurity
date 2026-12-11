//! SDF session, key wrapping and CBC + HMAC operations.

use std::io;
use std::ptr;
use std::sync::Arc;

use zeroize::Zeroizing;

use crate::backend::BackendError;

use super::api::SdfApi;
use super::ffi::*;
use super::format;

const SDF_LIB_PATH: &str = "/lib64/libsdf.so";
const WRAPPED_CAPACITY: usize = 512;

pub(crate) struct SdfProvider {
    api: Arc<SdfApi>,
    kek_index: u32,
    password: Zeroizing<Vec<u8>>,
}

impl SdfProvider {
    pub(crate) fn new(kek_index: u32, password: Zeroizing<Vec<u8>>) -> io::Result<SdfProvider> {
        Ok(SdfProvider {
            api: SdfApi::load(SDF_LIB_PATH)?,
            kek_index,
            password,
        })
    }

    pub(crate) fn check_access(&self) -> Result<(), BackendError> {
        self.with_session(|_| Ok(()))
    }

    pub(crate) fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>, BackendError> {
        if plaintext.len() > format::MAX_PLAINTEXT {
            return Err(BackendError::TooLarge);
        }
        let padded = format::zero_pad(plaintext);
        self.with_session(|session| {
            let enc = session.generate_key()?;
            let mac = session.generate_key()?;
            let iv = session.random_iv()?;
            let ciphertext = session.encrypt(&enc.key, &iv, &padded)?;
            let tag = session.calculate_mac(&mac.key, &ciphertext)?;
            format::encode(
                plaintext.len(),
                &enc.wrapped,
                &mac.wrapped,
                &iv,
                &ciphertext,
                &tag,
            )
        })
    }

    pub(crate) fn open_object(&self, payload: &[u8]) -> Result<Vec<u8>, BackendError> {
        let object = format::decode(payload)?;
        self.with_session(|session| {
            let mac = session.import_key(&object.wrapped_mac_key)?;
            let expected = session.calculate_mac(&mac, &object.ciphertext)?;
            if !format::constant_time_eq(&expected, &object.mac) {
                return Err(BackendError::Corrupt);
            }

            let enc = session.import_key(&object.wrapped_enc_key)?;
            let plaintext = session.decrypt(&enc, &object.iv, &object.ciphertext)?;
            format::strip_padding(plaintext, object.plaintext_len)
        })
    }

    fn with_session<T>(
        &self,
        f: impl FnOnce(&SdfSession) -> Result<T, BackendError>,
    ) -> Result<T, BackendError> {
        let session = SdfSession::open(self.api.clone(), self.kek_index, &self.password)?;
        f(&session)
    }
}

struct SdfSession {
    api: Arc<SdfApi>,
    device: SdfHandle,
    session: SdfHandle,
    kek_index: u32,
}

impl SdfSession {
    fn open(api: Arc<SdfApi>, kek_index: u32, password: &[u8]) -> Result<SdfSession, BackendError> {
        let mut device = ptr::null_mut();
        let ret = unsafe { (api.open_device)(&mut device) };
        if ret != SDR_OK {
            return Err(BackendError::Io);
        }

        let mut session = ptr::null_mut();
        let ret = unsafe { (api.open_session)(device, &mut session) };
        if ret != SDR_OK {
            unsafe {
                (api.close_device)(device);
            }
            return Err(BackendError::Io);
        }

        let ret = unsafe {
            (api.get_kek_access_right)(session, kek_index, password.as_ptr(), password.len() as u32)
        };
        if ret != SDR_OK {
            unsafe {
                (api.close_session)(session);
                (api.close_device)(device);
            }
            return Err(BackendError::Io);
        }

        Ok(SdfSession {
            api,
            device,
            session,
            kek_index,
        })
    }

    fn generate_key(&self) -> Result<KeyMaterial, BackendError> {
        let mut wrapped = vec![0u8; WRAPPED_CAPACITY];
        let mut wrapped_len = wrapped.len() as u32;
        let mut handle = ptr::null_mut();
        let ret = unsafe {
            (self.api.generate_key_with_kek)(
                self.session,
                128,
                SGD_SM4_CBC,
                self.kek_index,
                wrapped.as_mut_ptr(),
                &mut wrapped_len,
                &mut handle,
            )
        };
        if ret != SDR_OK || handle.is_null() {
            if !handle.is_null() {
                unsafe {
                    (self.api.destroy_key)(self.session, handle);
                }
            }
            return Err(BackendError::Io);
        }
        if wrapped_len == 0 || wrapped_len as usize > wrapped.len() {
            unsafe {
                (self.api.destroy_key)(self.session, handle);
            }
            return Err(BackendError::Io);
        }
        wrapped.truncate(wrapped_len as usize);
        Ok(KeyMaterial {
            wrapped,
            key: KeyHandle {
                api: self.api.clone(),
                session: self.session,
                handle,
            },
        })
    }

    fn import_key(&self, wrapped: &[u8]) -> Result<KeyHandle, BackendError> {
        let mut handle = ptr::null_mut();
        let ret = unsafe {
            (self.api.import_key_with_kek)(
                self.session,
                SGD_SM4_CBC,
                self.kek_index,
                wrapped.as_ptr(),
                wrapped.len() as u32,
                &mut handle,
            )
        };
        if ret != SDR_OK || handle.is_null() {
            if !handle.is_null() {
                unsafe {
                    (self.api.destroy_key)(self.session, handle);
                }
            }
            return Err(BackendError::Corrupt);
        }
        Ok(KeyHandle {
            api: self.api.clone(),
            session: self.session,
            handle,
        })
    }

    fn random_iv(&self) -> Result<[u8; IV_LENGTH], BackendError> {
        let mut iv = [0u8; IV_LENGTH];
        let ret =
            unsafe { (self.api.generate_random)(self.session, IV_LENGTH as u32, iv.as_mut_ptr()) };
        if ret != SDR_OK {
            return Err(BackendError::Io);
        }
        Ok(iv)
    }

    fn encrypt(
        &self,
        key: &KeyHandle,
        iv: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, BackendError> {
        let mut out = vec![0u8; plaintext.len() + 32];
        let mut out_len = out.len() as u32;
        let ret = unsafe {
            (self.api.encrypt)(
                self.session,
                key.raw(),
                SGD_SM4_CBC,
                iv.as_ptr(),
                plaintext.as_ptr(),
                plaintext.len() as u32,
                out.as_mut_ptr(),
                &mut out_len,
            )
        };
        if ret != SDR_OK || out_len as usize > out.len() {
            return Err(BackendError::Io);
        }
        out.truncate(out_len as usize);
        Ok(out)
    }

    fn decrypt(
        &self,
        key: &KeyHandle,
        iv: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, BackendError> {
        let mut out = vec![0u8; ciphertext.len()];
        let mut out_len = out.len() as u32;
        let ret = unsafe {
            (self.api.decrypt)(
                self.session,
                key.raw(),
                SGD_SM4_CBC,
                iv.as_ptr(),
                ciphertext.as_ptr(),
                ciphertext.len() as u32,
                out.as_mut_ptr(),
                &mut out_len,
            )
        };
        if ret != SDR_OK || out_len as usize > out.len() {
            return Err(BackendError::Corrupt);
        }
        out.truncate(out_len as usize);
        Ok(out)
    }

    fn calculate_mac(
        &self,
        key: &KeyHandle,
        data: &[u8],
    ) -> Result<[u8; MAC_LENGTH], BackendError> {
        let iv = [0u8; IV_LENGTH];
        let mut mac = [0u8; MAC_LENGTH];
        let mut mac_len = MAC_LENGTH as u32;
        let ret = unsafe {
            (self.api.calculate_mac)(
                self.session,
                key.raw(),
                SGD_SM3_MAC,
                iv.as_ptr(),
                data.as_ptr(),
                data.len() as u32,
                mac.as_mut_ptr(),
                &mut mac_len,
            )
        };
        if ret != SDR_OK || mac_len as usize != MAC_LENGTH {
            return Err(BackendError::Io);
        }
        Ok(mac)
    }
}

impl Drop for SdfSession {
    fn drop(&mut self) {
        unsafe {
            (self.api.release_kek_access_right)(self.session, self.kek_index);
            (self.api.close_session)(self.session);
            (self.api.close_device)(self.device);
        }
    }
}

struct KeyMaterial {
    wrapped: Vec<u8>,
    key: KeyHandle,
}

struct KeyHandle {
    api: Arc<SdfApi>,
    session: SdfHandle,
    handle: SdfHandle,
}

impl KeyHandle {
    fn raw(&self) -> SdfHandle {
        self.handle
    }
}

impl Drop for KeyHandle {
    fn drop(&mut self) {
        unsafe {
            (self.api.destroy_key)(self.session, self.handle);
        }
    }
}
