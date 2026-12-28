#ifndef VEILMESH_FFI_H
#define VEILMESH_FFI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Return codes */
#define VM_OK                   0
#define VM_ERR_NULL            -1
#define VM_ERR_INVALID_HANDLE  -2
#define VM_ERR_INVALID_UTF8    -3
#define VM_ERR_INVALID_ARG     -4
#define VM_ERR_ALREADY_RUNNING -5
#define VM_ERR_NOT_RUNNING     -6
#define VM_ERR_INTERNAL        -7

/* Memory budget constants (bytes) */
#define VM_POOL_SLOT_BYTES        2048
#define VM_TARGET_RSS_LIMIT_BYTES (20 * 1024 * 1024)
#define VM_IOS_JETSAM_LIMIT_BYTES (50 * 1024 * 1024)

/* Opaque handle representing a VeilMesh engine instance. */
typedef struct VmEngine VmEngine;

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
 * Destroy an engine instance. Safe to call with NULL or an already-freed handle.
 */
void vm_engine_free(VmEngine *engine);

/**
 * Start the engine. Returns VM_OK (0) on success or a negative error code.
 */
int32_t vm_engine_start(VmEngine *engine);

/**
 * Stop the engine and release bounded packet pool buffers.
 */
int32_t vm_engine_stop(VmEngine *engine);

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
