package dev.veilmesh.app

/**
 * JNI bridge for the VeilMesh Rust C-ABI library (`libveilmesh_ffi.so`).
 *
 * Maps 1:1 to exports in `crates/core-ffi/include/veilmesh.h`:
 *   vm_engine_create, vm_engine_free, vm_engine_start, vm_engine_stop,
 *   vm_engine_status_json, vm_engine_set_exit_node, vm_engine_memory_stats.
 */
object VeilMeshNative {
    const val VM_OK: Int = 0

    @Volatile
    var isLoaded: Boolean = false
        private set

    @Volatile
    var loadError: String? = null
        private set

    init {
        try {
            System.loadLibrary("veilmesh_ffi")
            isLoaded = true
        } catch (err: UnsatisfiedLinkError) {
            isLoaded = false
            loadError = err.message
        }
    }

    external fun engineCreate(configJson: String?): Long
    external fun engineFree(handle: Long)
    external fun engineStart(handle: Long): Int
    external fun engineStop(handle: Long): Int
    external fun engineSetExitNode(handle: Long, exitNodeHex: String?): Int
    external fun engineStatusJson(handle: Long): String?
    external fun engineMemoryStatsJson(handle: Long): String?
}
