//! Android JNI bridge skeleton for `dev.veilmesh.app.VeilMeshNative`.
//!
//! Intentionally uses raw C-ABI pointers so this crate carries zero extra
//! JNI crate dependencies. Desktop builds skip this module via
//! `#[cfg(target_os = "android")]`.

use std::ffi::{c_char, c_void, CStr};

use crate::{
    vm_engine_apply_policy_json, vm_engine_create, vm_engine_free, vm_engine_push_inbound_packet,
    vm_engine_set_exit_node, vm_engine_set_join_uri, vm_engine_set_tun_fd, vm_engine_start,
    vm_engine_status_json, vm_engine_stop, vm_string_free, VmEngine, VM_ERR_INVALID_ARG,
    VM_ERR_NULL,
};

/// Opaque JNI pointer aliases (matches `jni.h` ABI on Android).
pub type JniEnvPtr = *mut c_void;
pub type JClass = *mut c_void;
pub type JString = *mut c_void;
pub type JByteArray = *mut c_void;
pub type JLong = i64;
pub type JInt = i32;

/// `JNIEnv` function table slots referenced by this skeleton.
/// Full UTF-8 / byte-array marshaling hooks into `(*env)->GetStringUTFChars`,
/// `ReleaseStringUTFChars`, `GetByteArrayElements`, and `NewStringUTF` on device.
#[inline]
fn handle_from_jlong(handle: JLong) -> *mut VmEngine {
    if handle <= 0 {
        std::ptr::null_mut()
    } else {
        handle as usize as *mut VmEngine
    }
}

#[no_mangle]
pub unsafe extern "C" fn Java_dev_veilmesh_app_VeilMeshNative_engineCreate(
    _env: JniEnvPtr,
    _clazz: JClass,
    config_json_utf8: *const c_char,
) -> JLong {
    let engine = vm_engine_create(config_json_utf8);
    if engine.is_null() {
        0
    } else {
        engine as usize as JLong
    }
}

#[no_mangle]
pub unsafe extern "C" fn Java_dev_veilmesh_app_VeilMeshNative_engineFree(
    _env: JniEnvPtr,
    _clazz: JClass,
    handle: JLong,
) {
    vm_engine_free(handle_from_jlong(handle));
}

#[no_mangle]
pub unsafe extern "C" fn Java_dev_veilmesh_app_VeilMeshNative_engineStart(
    _env: JniEnvPtr,
    _clazz: JClass,
    handle: JLong,
) -> JInt {
    vm_engine_start(handle_from_jlong(handle))
}

#[no_mangle]
pub unsafe extern "C" fn Java_dev_veilmesh_app_VeilMeshNative_engineStop(
    _env: JniEnvPtr,
    _clazz: JClass,
    handle: JLong,
) -> JInt {
    vm_engine_stop(handle_from_jlong(handle))
}

#[no_mangle]
pub unsafe extern "C" fn Java_dev_veilmesh_app_VeilMeshNative_engineSetTunFd(
    _env: JniEnvPtr,
    _clazz: JClass,
    handle: JLong,
    fd: JInt,
) -> JInt {
    vm_engine_set_tun_fd(handle_from_jlong(handle), fd)
}

#[no_mangle]
pub unsafe extern "C" fn Java_dev_veilmesh_app_VeilMeshNative_enginePushInboundPacket(
    _env: JniEnvPtr,
    _clazz: JClass,
    handle: JLong,
    data: *const u8,
    len: JInt,
) -> JInt {
    if len < 0 {
        return VM_ERR_INVALID_ARG;
    }
    vm_engine_push_inbound_packet(handle_from_jlong(handle), data, len as usize)
}

#[no_mangle]
pub unsafe extern "C" fn Java_dev_veilmesh_app_VeilMeshNative_engineSetExitNode(
    _env: JniEnvPtr,
    _clazz: JClass,
    handle: JLong,
    exit_node_hex_utf8: *const c_char,
) -> JInt {
    vm_engine_set_exit_node(handle_from_jlong(handle), exit_node_hex_utf8)
}

#[no_mangle]
pub unsafe extern "C" fn Java_dev_veilmesh_app_VeilMeshNative_engineApplyPolicyJson(
    _env: JniEnvPtr,
    _clazz: JClass,
    handle: JLong,
    policy_json_utf8: *const c_char,
    root_pubkey_hex_utf8: *const c_char,
) -> JInt {
    vm_engine_apply_policy_json(
        handle_from_jlong(handle),
        policy_json_utf8,
        root_pubkey_hex_utf8,
    )
}

#[no_mangle]
pub unsafe extern "C" fn Java_dev_veilmesh_app_VeilMeshNative_engineSetJoinUri(
    _env: JniEnvPtr,
    _clazz: JClass,
    handle: JLong,
    join_uri_utf8: *const c_char,
) -> JInt {
    vm_engine_set_join_uri(handle_from_jlong(handle), join_uri_utf8)
}

#[no_mangle]
pub unsafe extern "C" fn Java_dev_veilmesh_app_VeilMeshNative_engineStatusJson(
    _env: JniEnvPtr,
    _clazz: JClass,
    handle: JLong,
) -> *mut c_char {
    let raw = vm_engine_status_json(handle_from_jlong(handle));
    if raw.is_null() {
        return std::ptr::null_mut();
    }
    raw
}

/// Helper to release a native UTF-8 buffer returned by `engineStatusJson`.
#[no_mangle]
pub unsafe extern "C" fn Java_dev_veilmesh_app_VeilMeshNative_stringFree(
    _env: JniEnvPtr,
    _clazz: JClass,
    ptr: *mut c_char,
) {
    if !ptr.is_null() {
        let _ = CStr::from_ptr(ptr);
        vm_string_free(ptr);
    }
}

/// Placeholder helper confirming Android `VpnService.protect(fd)` callback wiring.
#[no_mangle]
pub unsafe extern "C" fn Java_dev_veilmesh_app_VeilMeshNative_clearCallbacks(
    _env: JniEnvPtr,
    _clazz: JClass,
    handle: JLong,
) -> JInt {
    let eng = handle_from_jlong(handle);
    if eng.is_null() {
        return VM_ERR_NULL;
    }
    let r1 = crate::vm_engine_set_protect_callback(eng, None, std::ptr::null_mut());
    if r1 != 0 {
        return r1;
    }
    crate::vm_engine_set_packet_flow_callback(eng, None, std::ptr::null_mut())
}
