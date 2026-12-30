//! Two transports, one bounded JSON interface. Secret handles stay in Rust.
use envarin_core::{Peer, dispatch};

#[cfg(target_arch = "wasm32")]
mod web {
    use super::*;
    use wasm_bindgen::prelude::*;
    #[wasm_bindgen]
    pub struct Engine(Peer);
    #[wasm_bindgen]
    impl Engine {
        #[wasm_bindgen(constructor)]
        pub fn new() -> Result<Engine, JsError> {
            Peer::new()
                .map(Engine)
                .map_err(|_| JsError::new("initialization failed"))
        }
        pub fn call(&self, input: &str) -> Result<String, JsError> {
            dispatch(&self.0, input).map_err(|_| JsError::new("request rejected"))
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use super::*;
    use std::{
        ffi::{CStr, CString, c_char},
        panic::catch_unwind,
        ptr,
    };

    #[unsafe(no_mangle)]
    pub extern "C" fn envarin_new() -> *mut Peer {
        catch_unwind(|| Peer::new().ok().map(|p| Box::into_raw(Box::new(p))))
            .ok()
            .flatten()
            .unwrap_or(ptr::null_mut())
    }
    /// # Safety
    /// Pass a live peer and a valid NUL-terminated UTF-8 request. Caller owns the response.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn envarin_call(peer: *const Peer, input: *const c_char) -> *mut c_char {
        if input.is_null() || peer.is_null() {
            return ptr::null_mut();
        }
        catch_unwind(|| {
            let input = unsafe { CStr::from_ptr(input) }.to_str().ok()?;
            let result = dispatch(unsafe { &*peer }, input).ok()?;
            Some(CString::new(result).ok()?.into_raw())
        })
        .ok()
        .flatten()
        .unwrap_or(ptr::null_mut())
    }
    /// Save a bounded UTF-8 export to a new user-selected file. Opening the
    /// final name exclusively also works with a single-file macOS sandbox grant.
    /// # Safety
    /// Both arguments must remain valid NUL-terminated strings until return.
    #[cfg(unix)]
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn envarin_save_new(path: *const c_char, data: *const c_char) -> bool {
        use std::{fs, io::Write, os::unix::fs::OpenOptionsExt};
        if path.is_null() || data.is_null() {
            return false;
        }
        catch_unwind(|| {
            let path = unsafe { CStr::from_ptr(path) }.to_str().ok()?;
            let payload = unsafe { CStr::from_ptr(data) }.to_bytes();
            if payload.len() > 1024 * 1024 || !std::path::Path::new(path).is_absolute() {
                return None;
            }
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .ok()?;
            if file
                .write_all(payload)
                .and_then(|_| file.sync_all())
                .is_err()
            {
                let _ = fs::remove_file(path);
                return None;
            }
            Some(())
        })
        .ok()
        .flatten()
        .is_some()
    }

    /// # Safety
    /// Use exactly once per non-null string returned by envarin_call.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn envarin_free(text: *mut c_char) {
        if !text.is_null() {
            drop(unsafe { CString::from_raw(text) })
        }
    }
    /// # Safety
    /// Use exactly once per live peer when no calls are outstanding.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn envarin_close(peer: *mut Peer) {
        if !peer.is_null() {
            drop(unsafe { Box::from_raw(peer) })
        }
    }
}
