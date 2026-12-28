package dev.veilmesh.app

/**
 * JNI bridge for the VeilMesh Rust C-ABI library (`libveilmesh_ffi.so`).
 *
 * Maps 1:1 to exports in `crates/core-ffi/include/veilmesh.h`:
 *   vm_engine_create, vm_engine_free, vm_engine_start, vm_engine_stop,
 *   vm_engine_status_json, vm_engine_set_exit_node, vm_engine_set_tun_fd,
 *   vm_engine_set_protect_callback, vm_engine_push_inbound_packet,
 *   vm_engine_apply_policy_json, vm_engine_set_join_uri,
 *   vm_engine_memory_stats.
 */
object VeilMeshNative {
    const val VM_OK: Int = 0
    const val VM_ERR_NULL: Int = -1
    const val VM_ERR_INVALID_HANDLE: Int = -2
    const val VM_ERR_INVALID_UTF8: Int = -3
    const val VM_ERR_INVALID_ARG: Int = -4
    const val VM_ERR_ALREADY_RUNNING: Int = -5
    const val VM_ERR_NOT_RUNNING: Int = -6
    const val VM_ERR_INTERNAL: Int = -7

    const val TARGET_RSS_LIMIT_BYTES: Long = 20L * 1024L * 1024L
    const val IOS_JETSAM_LIMIT_BYTES: Long = 50L * 1024L * 1024L

    /**
     * Callback invoked by the native runtime to exempt an outbound socket fd
     * from the active VPN tunnel routes (via `VpnService.protect(socketFd)`).
     */
    fun interface ProtectSocketListener {
        fun protect(socketFd: Int): Boolean
    }

    @Volatile
    var isLoaded: Boolean = false
        private set

    @Volatile
    var loadError: String? = null
        private set

    @Volatile
    private var protectListener: ProtectSocketListener? = null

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

    external fun setTunFd(handle: Long, fd: Int): Int
    external fun setJoinUri(handle: Long, joinUri: String?): Int
    external fun applyPolicyJson(handle: Long, policyJson: String?, rootPubkeyHex: String?): Int
    external fun pushInboundPacket(handle: Long, packet: ByteArray, length: Int): Int
    external fun setProtectCallback(handle: Long, listener: ProtectSocketListener?): Int

    /**
     * Register a `VpnService.protect(fd)` callback bridge for the engine handle.
     */
    fun registerProtectListener(handle: Long, listener: ProtectSocketListener?): Int {
        protectListener = listener
        return setProtectCallback(handle, listener)
    }

    /**
     * Unregister the active protect callback for the engine handle.
     */
    fun clearProtectListener(handle: Long) {
        protectListener = null
        if (handle != 0L && isLoaded) {
            setProtectCallback(handle, null)
        }
    }

    /**
     * Static entry point invoked from native JNI (`core-ffi/src/jni.rs`) when an
     * outbound socket requires `VpnService.protect(socketFd)`.
     */
    @JvmStatic
    fun protectSocket(socketFd: Int): Boolean {
        val listener = protectListener ?: return false
        return listener.protect(socketFd)
    }
}
