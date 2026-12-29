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
