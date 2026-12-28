//! Clean-room C-ABI facade for VeilMesh core engine.
//!
//! Designed for mobile (iOS `NEPacketTunnelProvider` 50 MiB Jetsam limit, target <20 MiB RSS)
//! and desktop embedding. Handles are stored in a synchronized registry keyed by opaque
//! non-null integer handles so double-free and invalid-handle calls are safe and never
//! dereference freed memory.

use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use core_identity::{NetworkId, NodeId, NodeKeyPair, RootKeyPair, VirtualAddrs};
use serde::{Deserialize, Serialize};

/// Return codes for C-ABI functions.
pub const VM_OK: i32 = 0;
pub const VM_ERR_NULL: i32 = -1;
pub const VM_ERR_INVALID_HANDLE: i32 = -2;
pub const VM_ERR_INVALID_UTF8: i32 = -3;
pub const VM_ERR_INVALID_ARG: i32 = -4;
pub const VM_ERR_ALREADY_RUNNING: i32 = -5;
pub const VM_ERR_NOT_RUNNING: i32 = -6;
pub const VM_ERR_INTERNAL: i32 = -7;

/// Packet pool defaults tuned for iOS 50 MiB Jetsam ceiling (target <20 MiB RSS).
pub const DEFAULT_POOL_CAPACITY_SLOTS: usize = 256;
pub const MAX_POOL_CAPACITY_SLOTS: usize = 1024;
pub const POOL_SLOT_BYTES: usize = 2048;
pub const TARGET_RSS_LIMIT_BYTES: usize = 20 * 1024 * 1024;
pub const IOS_JETSAM_LIMIT_BYTES: usize = 50 * 1024 * 1024;

/// Opaque engine handle exposed across the C ABI.
/// Never constructed or dereferenced directly; its pointer value is an opaque handle ID.
#[repr(C)]
pub struct VmEngine {
    _private: [u8; 0],
}

/// Bounded memory statistics snapshot returned to host platforms (iOS/Android/Desktop).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VmMemoryStats {
    pub pool_capacity_slots: usize,
    pub pool_in_use_slots: usize,
    pub pool_slot_bytes: usize,
    pub pool_allocated_bytes: usize,
    pub pool_budget_bytes: usize,
    pub target_rss_limit_bytes: usize,
    pub ios_jetsam_limit_bytes: usize,
}

#[derive(Debug, Default, Deserialize)]
struct EngineConfig {
    #[serde(default)]
    network_id_hex: Option<String>,
    #[serde(default)]
    node_name: Option<String>,
    #[serde(default)]
    rendezvous_addr: Option<String>,
    #[serde(default)]
    packet_pool_capacity: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
struct EngineStatus {
    state: &'static str,
    node_id: String,
    network_id: String,
    virtual_ipv4: String,
    virtual_ipv6: String,
    exit_node: Option<String>,
    node_name: String,
    rendezvous_addr: Option<String>,
    started_at_sec: Option<u64>,
    pool_capacity_slots: usize,
    pool_in_use_slots: usize,
    pool_slot_bytes: usize,
    pool_budget_bytes: usize,
    target_rss_limit_bytes: usize,
    ios_jetsam_limit_bytes: usize,
}

struct BoundedPacketPool {
    capacity_slots: usize,
    slot_bytes: usize,
    buffers: Vec<Vec<u8>>,
    in_use: usize,
}

impl BoundedPacketPool {
    fn new(capacity_slots: usize) -> Self {
        let clamped = capacity_slots.clamp(1, MAX_POOL_CAPACITY_SLOTS);
        Self {
            capacity_slots: clamped,
            slot_bytes: POOL_SLOT_BYTES,
            buffers: Vec::new(),
            in_use: 0,
        }
    }

    fn stats(&self) -> VmMemoryStats {
        let budget = self.capacity_slots * self.slot_bytes;
        let allocated = self.buffers.len() * self.slot_bytes;
        VmMemoryStats {
            pool_capacity_slots: self.capacity_slots,
            pool_in_use_slots: self.in_use,
            pool_slot_bytes: self.slot_bytes,
            pool_allocated_bytes: allocated,
            pool_budget_bytes: budget,
            target_rss_limit_bytes: TARGET_RSS_LIMIT_BYTES,
            ios_jetsam_limit_bytes: IOS_JETSAM_LIMIT_BYTES,
        }
    }

    fn release_all(&mut self) {
        self.buffers.clear();
        self.buffers.shrink_to_fit();
        self.in_use = 0;
    }
}

struct EngineState {
    network_id: NetworkId,
    node_keys: NodeKeyPair,
    virtual_addrs: VirtualAddrs,
    node_name: String,
    rendezvous_addr: Option<String>,
    exit_node: Option<NodeId>,
    running: bool,
    started_at_sec: Option<u64>,
    packet_pool: BoundedPacketPool,
}

impl EngineState {
    fn new(cfg: EngineConfig) -> Result<Self, i32> {
        let network_id = match cfg.network_id_hex.as_deref() {
            Some(s) if !s.trim().is_empty() => {
                NetworkId::from_hex(s.trim()).map_err(|_| VM_ERR_INVALID_ARG)?
            }
            _ => RootKeyPair::generate().network_id(),
        };
        let node_keys = NodeKeyPair::generate();
        let virtual_addrs = VirtualAddrs::derive(&network_id, &node_keys.node_id());
        let capacity = cfg
            .packet_pool_capacity
            .unwrap_or(DEFAULT_POOL_CAPACITY_SLOTS);
        let node_name = cfg
            .node_name
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "veilmesh-client".to_string());
        let rendezvous_addr = cfg.rendezvous_addr.filter(|s| !s.trim().is_empty());

        Ok(Self {
            network_id,
            node_keys,
            virtual_addrs,
            node_name,
            rendezvous_addr,
            exit_node: None,
            running: false,
            started_at_sec: None,
            packet_pool: BoundedPacketPool::new(capacity),
        })
    }

    fn status(&self) -> EngineStatus {
        let stats = self.packet_pool.stats();
        EngineStatus {
            state: if self.running { "running" } else { "stopped" },
            node_id: self.node_keys.node_id().to_hex(),
            network_id: self.network_id.to_hex(),
            virtual_ipv4: self.virtual_addrs.ipv4.to_string(),
            virtual_ipv6: self.virtual_addrs.ipv6.to_string(),
            exit_node: self.exit_node.map(|id| id.to_hex()),
            node_name: self.node_name.clone(),
            rendezvous_addr: self.rendezvous_addr.clone(),
            started_at_sec: self.started_at_sec,
            pool_capacity_slots: stats.pool_capacity_slots,
            pool_in_use_slots: stats.pool_in_use_slots,
            pool_slot_bytes: stats.pool_slot_bytes,
            pool_budget_bytes: stats.pool_budget_bytes,
            target_rss_limit_bytes: stats.target_rss_limit_bytes,
            ios_jetsam_limit_bytes: stats.ios_jetsam_limit_bytes,
        }
    }
}

static NEXT_HANDLE_ID: AtomicU64 = AtomicU64::new(1);
static ENGINE_REGISTRY: OnceLock<Mutex<HashMap<usize, EngineState>>> = OnceLock::new();

fn registry() -> &'static Mutex<HashMap<usize, EngineState>> {
    ENGINE_REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

fn handle_key(engine: *mut VmEngine) -> Option<usize> {
    if engine.is_null() {
        None
    } else {
        Some(engine as usize)
    }
}

fn unix_now_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

unsafe fn read_c_str_optional<'a>(ptr: *const c_char) -> Result<Option<&'a str>, i32> {
    if ptr.is_null() {
        return Ok(None);
    }
    CStr::from_ptr(ptr)
        .to_str()
        .map(Some)
        .map_err(|_| VM_ERR_INVALID_UTF8)
}

/// Create a new VeilMesh engine instance.
///
/// `config_json` may be NULL for defaults, or a UTF-8 JSON object with optional fields:
/// `network_id_hex`, `node_name`, `rendezvous_addr`, `packet_pool_capacity`.
/// Returns NULL on invalid configuration or internal failure.
#[no_mangle]
pub unsafe extern "C" fn vm_engine_create(config_json: *const c_char) -> *mut VmEngine {
    catch_unwind(AssertUnwindSafe(|| {
        let cfg = match read_c_str_optional(config_json) {
            Ok(Some(s)) if !s.trim().is_empty() => match serde_json::from_str::<EngineConfig>(s) {
                Ok(parsed) => parsed,
                Err(_) => return std::ptr::null_mut(),
            },
            Ok(_) => EngineConfig::default(),
            Err(_) => return std::ptr::null_mut(),
        };

        let state = match EngineState::new(cfg) {
            Ok(s) => s,
            Err(_) => return std::ptr::null_mut(),
        };

        let id = NEXT_HANDLE_ID.fetch_add(1, Ordering::Relaxed) as usize;
        if id == 0 {
            return std::ptr::null_mut();
        }
        let mut map = match registry().lock() {
            Ok(guard) => guard,
            Err(_) => return std::ptr::null_mut(),
        };
        map.insert(id, state);
        id as *mut VmEngine
    }))
    .unwrap_or(std::ptr::null_mut())
}

/// Destroy an engine instance. Safe to call with NULL or an already-freed handle.
#[no_mangle]
pub unsafe extern "C" fn vm_engine_free(engine: *mut VmEngine) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let Some(key) = handle_key(engine) else {
            return;
        };
        if let Ok(mut map) = registry().lock() {
            if let Some(mut state) = map.remove(&key) {
                state.running = false;
                state.packet_pool.release_all();
            }
        }
    }));
}

/// Start the engine. Returns `VM_OK` (0) on success or a negative error code.
#[no_mangle]
pub unsafe extern "C" fn vm_engine_start(engine: *mut VmEngine) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(key) = handle_key(engine) else {
            return VM_ERR_NULL;
        };
        let mut map = match registry().lock() {
            Ok(guard) => guard,
            Err(_) => return VM_ERR_INTERNAL,
        };
        let Some(state) = map.get_mut(&key) else {
            return VM_ERR_INVALID_HANDLE;
        };
        if state.running {
            return VM_ERR_ALREADY_RUNNING;
        }
        state.running = true;
        state.started_at_sec = Some(unix_now_sec());
        VM_OK
    }))
    .unwrap_or(VM_ERR_INTERNAL)
}

/// Stop the engine and release bounded packet pool buffers.
#[no_mangle]
pub unsafe extern "C" fn vm_engine_stop(engine: *mut VmEngine) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(key) = handle_key(engine) else {
            return VM_ERR_NULL;
        };
        let mut map = match registry().lock() {
            Ok(guard) => guard,
            Err(_) => return VM_ERR_INTERNAL,
        };
        let Some(state) = map.get_mut(&key) else {
            return VM_ERR_INVALID_HANDLE;
        };
        if !state.running {
            return VM_ERR_NOT_RUNNING;
        }
        state.running = false;
        state.started_at_sec = None;
        state.packet_pool.release_all();
        VM_OK
    }))
    .unwrap_or(VM_ERR_INTERNAL)
}

/// Configure or clear the active exit node (64-char hex Ed25519 NodeId).
/// Passing NULL or empty string clears the exit node.
#[no_mangle]
pub unsafe extern "C" fn vm_engine_set_exit_node(
    engine: *mut VmEngine,
    exit_node_hex: *const c_char,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(key) = handle_key(engine) else {
            return VM_ERR_NULL;
        };
        let parsed_exit = match read_c_str_optional(exit_node_hex) {
            Ok(Some(s)) if !s.trim().is_empty() => match NodeId::from_hex(s.trim()) {
                Ok(id) => Some(id),
                Err(_) => return VM_ERR_INVALID_ARG,
            },
            Ok(_) => None,
            Err(code) => return code,
        };

        let mut map = match registry().lock() {
            Ok(guard) => guard,
            Err(_) => return VM_ERR_INTERNAL,
        };
        let Some(state) = map.get_mut(&key) else {
            return VM_ERR_INVALID_HANDLE;
        };
        state.exit_node = parsed_exit;
        VM_OK
    }))
    .unwrap_or(VM_ERR_INTERNAL)
}

/// Serialize the current engine status as a heap-allocated UTF-8 JSON C string.
/// Caller must release the returned pointer with `vm_string_free`.
/// Returns NULL on invalid/null handle.
#[no_mangle]
pub unsafe extern "C" fn vm_engine_status_json(engine: *mut VmEngine) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(key) = handle_key(engine) else {
            return std::ptr::null_mut();
        };
        let status = {
            let map = match registry().lock() {
                Ok(guard) => guard,
                Err(_) => return std::ptr::null_mut(),
            };
            let Some(state) = map.get(&key) else {
                return std::ptr::null_mut();
            };
            state.status()
        };
        let json = match serde_json::to_string(&status) {
            Ok(j) => j,
            Err(_) => return std::ptr::null_mut(),
        };
        match CString::new(json) {
            Ok(cs) => cs.into_raw(),
            Err(_) => std::ptr::null_mut(),
        }
    }))
    .unwrap_or(std::ptr::null_mut())
}

/// Write bounded memory statistics for the engine into `out_stats`.
#[no_mangle]
pub unsafe extern "C" fn vm_engine_memory_stats(
    engine: *mut VmEngine,
    out_stats: *mut VmMemoryStats,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(key) = handle_key(engine) else {
            return VM_ERR_NULL;
        };
        if out_stats.is_null() {
            return VM_ERR_NULL;
        }
        let map = match registry().lock() {
            Ok(guard) => guard,
            Err(_) => return VM_ERR_INTERNAL,
        };
        let Some(state) = map.get(&key) else {
            return VM_ERR_INVALID_HANDLE;
        };
        *out_stats = state.packet_pool.stats();
        VM_OK
    }))
    .unwrap_or(VM_ERR_INTERNAL)
}

/// Free a C string previously returned by `vm_engine_status_json`. Safe on NULL.
#[no_mangle]
pub unsafe extern "C" fn vm_string_free(s: *mut c_char) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !s.is_null() {
            drop(CString::from_raw(s));
        }
    }));
}

#[cfg(test)]
mod tests {
    use super::*;

    unsafe fn take_status_json(engine: *mut VmEngine) -> serde_json::Value {
        let raw = vm_engine_status_json(engine);
        assert!(!raw.is_null(), "expected non-null status JSON");
        let text = CStr::from_ptr(raw).to_str().expect("utf8").to_string();
        vm_string_free(raw);
        serde_json::from_str(&text).expect("valid json")
    }

    #[test]
    fn lifecycle_create_configure_start_status_stop_free() {
        let root = RootKeyPair::generate();
        let exit_node = NodeKeyPair::generate();
        let cfg = serde_json::json!({
            "network_id_hex": root.network_id().to_hex(),
            "node_name": "test-iphone",
            "rendezvous_addr": "127.0.0.1:443",
            "packet_pool_capacity": 128
        });
        let cfg_c = CString::new(cfg.to_string()).unwrap();
        let exit_c = CString::new(exit_node.node_id().to_hex()).unwrap();

        unsafe {
            let engine = vm_engine_create(cfg_c.as_ptr());
            assert!(!engine.is_null());

            let initial = take_status_json(engine);
            assert_eq!(initial["state"], "stopped");
            assert_eq!(initial["node_name"], "test-iphone");
            assert!(initial["virtual_ipv4"].as_str().unwrap().starts_with("100."));
            assert!(initial["virtual_ipv6"].as_str().unwrap().starts_with("fd"));
            assert!(initial["exit_node"].is_null());

            assert_eq!(vm_engine_set_exit_node(engine, exit_c.as_ptr()), VM_OK);
            assert_eq!(vm_engine_start(engine), VM_OK);
            assert_eq!(vm_engine_start(engine), VM_ERR_ALREADY_RUNNING);

            let running = take_status_json(engine);
            assert_eq!(running["state"], "running");
            assert_eq!(running["exit_node"], exit_node.node_id().to_hex());
            assert!(running["started_at_sec"].as_u64().is_some());

            let mut stats = VmMemoryStats::default();
            assert_eq!(vm_engine_memory_stats(engine, &mut stats), VM_OK);
            assert_eq!(stats.pool_capacity_slots, 128);
            assert_eq!(stats.pool_slot_bytes, POOL_SLOT_BYTES);
            assert_eq!(stats.pool_budget_bytes, 128 * POOL_SLOT_BYTES);
            assert!(stats.pool_budget_bytes < TARGET_RSS_LIMIT_BYTES);
            assert_eq!(stats.ios_jetsam_limit_bytes, IOS_JETSAM_LIMIT_BYTES);

            // Clear exit node.
            assert_eq!(vm_engine_set_exit_node(engine, std::ptr::null()), VM_OK);
            let cleared = take_status_json(engine);
            assert!(cleared["exit_node"].is_null());

            assert_eq!(vm_engine_stop(engine), VM_OK);
            assert_eq!(vm_engine_stop(engine), VM_ERR_NOT_RUNNING);

            let stopped = take_status_json(engine);
            assert_eq!(stopped["state"], "stopped");

            vm_engine_free(engine);
            // Double-free guard: must not crash and handle becomes invalid.
            vm_engine_free(engine);
            assert_eq!(vm_engine_start(engine), VM_ERR_INVALID_HANDLE);
            assert!(vm_engine_status_json(engine).is_null());
        }
    }

    #[test]
    fn null_pointer_and_invalid_input_safety() {
        unsafe {
            assert_eq!(vm_engine_start(std::ptr::null_mut()), VM_ERR_NULL);
            assert_eq!(vm_engine_stop(std::ptr::null_mut()), VM_ERR_NULL);
            assert_eq!(
                vm_engine_set_exit_node(std::ptr::null_mut(), std::ptr::null()),
                VM_ERR_NULL
            );
            assert!(vm_engine_status_json(std::ptr::null_mut()).is_null());
            assert_eq!(
                vm_engine_memory_stats(std::ptr::null_mut(), std::ptr::null_mut()),
                VM_ERR_NULL
            );
            vm_engine_free(std::ptr::null_mut());
            vm_string_free(std::ptr::null_mut());

            let bad_cfg = CString::new("{not-json").unwrap();
            assert!(vm_engine_create(bad_cfg.as_ptr()).is_null());

            let engine = vm_engine_create(std::ptr::null());
            assert!(!engine.is_null());
            let bad_exit = CString::new("not-hex").unwrap();
            assert_eq!(vm_engine_set_exit_node(engine, bad_exit.as_ptr()), VM_ERR_INVALID_ARG);
            assert_eq!(vm_engine_memory_stats(engine, std::ptr::null_mut()), VM_ERR_NULL);
            vm_engine_free(engine);
        }
    }

    #[test]
    fn packet_pool_capacity_is_bounded() {
        let cfg = serde_json::json!({ "packet_pool_capacity": 999999 });
        let cfg_c = CString::new(cfg.to_string()).unwrap();
        unsafe {
            let engine = vm_engine_create(cfg_c.as_ptr());
            assert!(!engine.is_null());
            let mut stats = VmMemoryStats::default();
            assert_eq!(vm_engine_memory_stats(engine, &mut stats), VM_OK);
            assert_eq!(stats.pool_capacity_slots, MAX_POOL_CAPACITY_SLOTS);
            assert!(stats.pool_budget_bytes < TARGET_RSS_LIMIT_BYTES);
            vm_engine_free(engine);
        }
    }
}
