package dev.veilmesh.app

import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.util.Log
import org.json.JSONObject

/**
 * Android VpnService backed by VeilMesh `core-ffi`.
 *
 * Configures dual-stack virtual addressing, optional full-exit default routes
 * with DNS handoff, registers `VpnService.protect(fd)` to prevent routing loops,
 * and hands ownership of the detached TUN fd to `VeilMeshNative.setTunFd(fd)`.
 */
class VeilMeshVpnService : VpnService() {
    companion object {
        private const val TAG = "VeilMeshVpnService"
        const val ACTION_START = "dev.veilmesh.app.action.START"
        const val ACTION_STOP = "dev.veilmesh.app.action.STOP"

        const val EXTRA_CONFIG_JSON = "config_json"
        const val EXTRA_JOIN_URI = "join_uri"
        const val EXTRA_EXIT_NODE_HEX = "exit_node_hex"
        const val EXTRA_FULL_EXIT_ENABLED = "full_exit_enabled"
        const val EXTRA_EXIT_DNS_IPV4 = "exit_dns_ipv4"
        const val EXTRA_EXIT_DNS_IPV6 = "exit_dns_ipv6"
        const val EXTRA_POLICY_JSON = "policy_json"
        const val EXTRA_ROOT_PUBKEY_HEX = "root_pubkey_hex"

        private const val DEFAULT_MTU = 1420
        private const val DEFAULT_IPV4 = "100.64.0.2"
        private const val DEFAULT_IPV6 = "fd00::2"
        private const val DEFAULT_EXIT_DNS_IPV4 = "100.64.0.1"
        private const val DEFAULT_EXIT_DNS_IPV6 = "fd00::1"

        @Volatile
        var isRunning: Boolean = false
            private set

        @Volatile
        var lastStatusJson: String? = null
            private set

        @Volatile
        var lastMemoryStatsJson: String? = null
            private set

        @Volatile
        var lastError: String? = null
            private set
    }

    private var engineHandle: Long = 0L
    private var tunInterface: ParcelFileDescriptor? = null
    private var detachedTunFd: Int = -1

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopTunnel()
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_START, null -> {
                val configJson = intent?.getStringExtra(EXTRA_CONFIG_JSON)
                val joinUri = intent?.getStringExtra(EXTRA_JOIN_URI)
                val exitNodeHex = intent?.getStringExtra(EXTRA_EXIT_NODE_HEX)
                val fullExitEnabled = intent?.getBooleanExtra(
                    EXTRA_FULL_EXIT_ENABLED,
                    !exitNodeHex.isNullOrBlank()
                ) ?: !exitNodeHex.isNullOrBlank()
                val exitDnsIpv4 = intent?.getStringExtra(EXTRA_EXIT_DNS_IPV4)
                    ?.takeIf { it.isNotBlank() } ?: DEFAULT_EXIT_DNS_IPV4
                val exitDnsIpv6 = intent?.getStringExtra(EXTRA_EXIT_DNS_IPV6)
                    ?.takeIf { it.isNotBlank() } ?: DEFAULT_EXIT_DNS_IPV6
                val policyJson = intent?.getStringExtra(EXTRA_POLICY_JSON)
                val rootPubkeyHex = intent?.getStringExtra(EXTRA_ROOT_PUBKEY_HEX)

                startTunnel(
                    configJson = configJson,
                    joinUri = joinUri,
                    exitNodeHex = exitNodeHex,
                    fullExitEnabled = fullExitEnabled,
                    exitDnsIpv4 = exitDnsIpv4,
                    exitDnsIpv6 = exitDnsIpv6,
                    policyJson = policyJson,
                    rootPubkeyHex = rootPubkeyHex
                )
            }
        }
        return START_STICKY
    }

    private fun startTunnel(
        configJson: String?,
        joinUri: String?,
        exitNodeHex: String?,
        fullExitEnabled: Boolean,
        exitDnsIpv4: String,
        exitDnsIpv6: String,
        policyJson: String?,
        rootPubkeyHex: String?
    ) {
        if (!VeilMeshNative.isLoaded) {
            lastError = "libveilmesh_ffi.so unavailable: ${VeilMeshNative.loadError}"
            Log.e(TAG, lastError!!)
            stopSelf()
            return
        }
        if (engineHandle != 0L) {
            Log.i(TAG, "VeilMesh tunnel already active")
            return
        }

        lastError = null
        val handle = VeilMeshNative.engineCreate(configJson)
        if (handle == 0L) {
            lastError = "vm_engine_create returned null handle"
            Log.e(TAG, lastError!!)
            stopSelf()
            return
        }
        engineHandle = handle

        // Register VpnService.protect(fd) BEFORE starting the engine to prevent routing loops.
        val protectRc = VeilMeshNative.registerProtectListener(handle) { socketFd ->
            val ok = protect(socketFd)
            if (!ok) {
                Log.w(TAG, "VpnService.protect($socketFd) returned false")
            }
            ok
        }
        if (protectRc != VeilMeshNative.VM_OK) {
            Log.w(TAG, "vm_engine_set_protect_callback returned rc=$protectRc")
        }

        if (!joinUri.isNullOrBlank()) {
            val joinRc = VeilMeshNative.setJoinUri(handle, joinUri.trim())
            if (joinRc != VeilMeshNative.VM_OK) {
                lastError = "vm_engine_set_join_uri failed with rc=$joinRc"
                Log.e(TAG, lastError!!)
                stopTunnel()
                stopSelf()
                return
            }
        }

        if (!policyJson.isNullOrBlank() && !rootPubkeyHex.isNullOrBlank()) {
            val policyRc = VeilMeshNative.applyPolicyJson(handle, policyJson, rootPubkeyHex)
            if (policyRc != VeilMeshNative.VM_OK) {
                lastError = "vm_engine_apply_policy_json failed with rc=$policyRc"
                Log.e(TAG, lastError!!)
                stopTunnel()
                stopSelf()
                return
            }
        }

        if (!exitNodeHex.isNullOrBlank()) {
            val exitRc = VeilMeshNative.engineSetExitNode(handle, exitNodeHex.trim())
            if (exitRc != VeilMeshNative.VM_OK) {
                lastError = "vm_engine_set_exit_node failed with rc=$exitRc"
                Log.e(TAG, lastError!!)
                stopTunnel()
                stopSelf()
                return
            }
        }

        val startRc = VeilMeshNative.engineStart(handle)
        if (startRc != VeilMeshNative.VM_OK) {
            lastError = "vm_engine_start failed with rc=$startRc"
            Log.e(TAG, lastError!!)
            stopTunnel()
            stopSelf()
            return
        }

        val statusRaw = VeilMeshNative.engineStatusJson(handle)
        lastStatusJson = statusRaw
        lastMemoryStatsJson = VeilMeshNative.engineMemoryStatsJson(handle)

        val status = statusRaw?.let { runCatching { JSONObject(it) }.getOrNull() }
        val ipv4 = status?.optString("virtual_ipv4")?.takeIf { it.isNotBlank() } ?: DEFAULT_IPV4
        val ipv6 = status?.optString("virtual_ipv6")?.takeIf { it.isNotBlank() } ?: DEFAULT_IPV6

        val builder = Builder()
            .setSession("VeilMesh")
            .setMtu(DEFAULT_MTU)
            .addAddress(ipv4, 10)
            .addAddress(ipv6, 64)
            .addRoute("100.64.0.0", 10)
            .addRoute("fd00::", 8)

        if (fullExitEnabled) {
            builder
                .addRoute("0.0.0.0", 0)
                .addRoute("::", 0)
                .addDnsServer(exitDnsIpv4)
                .addDnsServer(exitDnsIpv6)
        }

        val pfd = builder.establish()
        if (pfd == null) {
            lastError = "VpnService.Builder.establish() returned null"
            Log.e(TAG, lastError!!)
            stopTunnel()
            stopSelf()
            return
        }

        val fd = pfd.detachFd()
        val tunRc = VeilMeshNative.setTunFd(handle, fd)
        if (tunRc != VeilMeshNative.VM_OK) {
            lastError = "vm_engine_set_tun_fd($fd) failed with rc=$tunRc"
            Log.e(TAG, lastError!!)
            runCatching { ParcelFileDescriptor.adoptFd(fd).close() }
            stopTunnel()
            stopSelf()
            return
        }

        detachedTunFd = fd
        tunInterface = null
        isRunning = true
        Log.i(
            TAG,
            "VeilMesh TUN established: fd=$fd ipv4=$ipv4 ipv6=$ipv6 mtu=$DEFAULT_MTU fullExit=$fullExitEnabled"
        )
    }

    private fun stopTunnel() {
        isRunning = false

        tunInterface?.runCatching { close() }
        tunInterface = null

        val handle = engineHandle
        engineHandle = 0L
        detachedTunFd = -1

        if (handle != 0L && VeilMeshNative.isLoaded) {
            VeilMeshNative.clearProtectListener(handle)
            VeilMeshNative.engineStop(handle)
            VeilMeshNative.engineFree(handle)
        }
        lastStatusJson = null
        lastMemoryStatsJson = null
    }

    override fun onRevoke() {
        Log.i(TAG, "VPN permission revoked; tearing down VeilMesh tunnel")
        stopTunnel()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopTunnel()
        super.onDestroy()
    }
}
