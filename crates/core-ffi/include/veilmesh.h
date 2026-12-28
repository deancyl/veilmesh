#ifndef VEILMESH_FFI_H
#define VEILMESH_FFI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Return codes */
#define VM_OK                    0
#define VM_ERR_NULL             -1
#define VM_ERR_INVALID_HANDLE   -2
#define VM_ERR_INVALID_UTF8     -3
#define VM_ERR_INVALID_ARG      -4
#define VM_ERR_ALREADY_RUNNING  -5
#define VM_ERR_NOT_RUNNING      -6
#define VM_ERR_INTERNAL         -7
#define VM_ERR_POOL_FULL        -8
#define VM_ERR_OVERSIZED        -9
#define VM_ERR_POLICY_INVALID  -10
#define VM_ERR_STALE_EPOCH     -11

/* Memory budget constants (bytes) */
#define VM_DEFAULT_POOL_CAPACITY_SLOTS 256
#define VM_MAX_POOL_CAPACITY_SLOTS     1024
#define VM_POOL_SLOT_BYTES             2048
#define VM_TARGET_RSS_LIMIT_BYTES      (20 * 1024 * 1024)
#define VM_IOS_JETSAM_LIMIT_BYTES      (50 * 1024 * 1024)

/* Opaque handle representing a VeilMesh engine instance. */
typedef struct VmEngine VmEngine;

/* Android VpnService.protect(fd) callback signature. Returns VM_OK (0) on success. */
typedef int32_t (*VmProtectSocketFn)(int32_t fd, void *user_data);

/* iOS NEPacketTunnelFlow.writePackets / outbound packet delivery callback signature. */
typedef void (*VmPacketOutputFn)(const uint8_t *data, size_t len, void *user_data);

/* Bounded internal packet pool memory statistics. */
typedef struct VmMemoryStats {
    size_t pool_capacity_slots;
    size_t pool_in_use_slots;
    size_t pool_slot_bytes;
    size_t pool_allocated_bytes;
    size_t pool_budget_bytes;
    size_t target_rss_limit_bytes;
    size_t ios_jetsam_limit_bytes;
} VmMemoryStats;

/**
 * Create a new VeilMesh engine instance.
 * config_json may be NULL for defaults, or a UTF-8 JSON object with optional fields:
 *   network_id_hex, node_name, rendezvous_addr, packet_pool_capacity
 * Returns NULL on invalid configuration or internal failure.
 */
VmEngine *vm_engine_create(const char *config_json);

/**
 * Destroy an engine instance, stopping its embedded Tokio runtime if active.
 * Safe to call with NULL or an already-freed handle.
 */
void vm_engine_free(VmEngine *engine);

/**
 * Start the engine and its embedded lightweight Tokio runtime.
 * Returns VM_OK (0) on success or a negative error code.
 */
int32_t vm_engine_start(VmEngine *engine);

/**
 * Stop the engine, join its embedded Tokio runtime, and release packet pool buffers.
 */
int32_t vm_engine_stop(VmEngine *engine);

/**
 * Store a TUN file descriptor handed off from Android VpnService.detachFd() or iOS utun.
 * Rejects negative descriptors with VM_ERR_INVALID_ARG.
 */
int32_t vm_engine_set_tun_fd(VmEngine *engine, int32_t fd);

/**
 * Register or clear the Android VpnService.protect(fd) callback hook.
 * Passing NULL clears the callback.
 */
int32_t vm_engine_set_protect_callback(
    VmEngine *engine,
    VmProtectSocketFn cb,
    void *user_data
);

/**
 * Register or clear the iOS NEPacketTunnelFlow.writePackets outbound callback hook.
 * Passing NULL clears the callback.
 */
int32_t vm_engine_set_packet_flow_callback(
    VmEngine *engine,
    VmPacketOutputFn cb,
    void *user_data
);

/**
 * Push an inbound packet from the OS TUN device into the bounded packet pool.
 * Returns VM_ERR_OVERSIZED if len > VM_POOL_SLOT_BYTES, VM_ERR_POOL_FULL when full,
 * or VM_OK on acceptance. If a packet-flow callback is registered, the packet is
 * delivered outside the engine lock and the slot is immediately reclaimed.
 */
int32_t vm_engine_push_inbound_packet(
    VmEngine *engine,
    const uint8_t *data,
    size_t len
);

/**
 * Parse and verify a SignedPolicyDocument JSON payload with strict monotonic epoch
 * anti-rollback via core-identity.
 */
int32_t vm_engine_apply_policy_json(
    VmEngine *engine,
    const char *policy_json,
    const char *root_pubkey_hex
);

/**
 * Validate and store a veilmesh://join?... URI, updating rendezvous/network config.
 */
int32_t vm_engine_set_join_uri(VmEngine *engine, const char *join_uri);

/**
 * Configure or clear the active exit node (64-char hex Ed25519 NodeId).
 * Passing NULL or an empty string clears the exit node.
 */
int32_t vm_engine_set_exit_node(VmEngine *engine, const char *exit_node_hex);

/**
 * Serialize current engine status as a heap-allocated UTF-8 JSON C string.
 * Caller must release the returned pointer with vm_string_free().
 * Returns NULL on NULL or invalid handle.
 */
char *vm_engine_status_json(VmEngine *engine);

/**
 * Populate out_stats with bounded memory statistics for the engine.
 */
int32_t vm_engine_memory_stats(VmEngine *engine, VmMemoryStats *out_stats);

/**
 * Free a string returned by vm_engine_status_json(). Safe on NULL.
 */
void vm_string_free(char *s);

#ifdef __cplusplus
}
#endif

#endif /* VEILMESH_FFI_H */
