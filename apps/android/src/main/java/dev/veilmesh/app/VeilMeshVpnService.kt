package dev.veilmesh.app

import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.util.Log
import org.json.JSONObject

/**
 * Android VpnService skeleton backed by VeilMesh `core-ffi`.
 */
class VeilMeshVpnService : VpnService() {
    companion object {
        private const val TAG = "VeilMeshVpnService"
        const val ACTION_START = "dev.veilmesh.app.action.START"
        const val ACTION_STOP = "dev.veilmesh.app.action.STOP"
        const val EXTRA_CONFIG_JSON = "config_json"
        const val EXTRA_EXIT_NODE_HEX = "exit_node_hex"
        private const val DEFAULT_MTU = 1420
    }

    private var engineHandle: Long = 0L
    private var tunInterface: ParcelFileDescriptor? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopTunnel()
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_START, null -> {
                val configJson = intent?.getStringExtra(EXTRA_CONFIG_JSON)
                val exitNodeHex = intent?.getStringExtra(EXTRA_EXIT_NODE_HEX)
                startTunnel(configJson, exitNodeHex)
            }
        }
        return START_STICKY
    }

    private fun startTunnel(configJson: String?, exitNodeHex: String?) {
        if (!VeilMeshNative.isLoaded) {
            Log.e(TAG, "libveilmesh_ffi.so unavailable: ${VeilMeshNative.loadError}")
            stopSelf()
            return
        }
        if (engineHandle != 0L) {
            Log.i(TAG, "VeilMesh tunnel already active")
            return
        }

        val handle = VeilMeshNative.engineCreate(configJson)
        if (handle == 0L) {
            Log.e(TAG, "vm_engine_create returned null handle")
            stopSelf()
            return
        }
        engineHandle = handle

        if (!exitNodeHex.isNullOrBlank()) {
            val rc = VeilMeshNative.engineSetExitNode(handle, exitNodeHex)
            if (rc != VeilMeshNative.VM_OK) {
                Log.w(TAG, "vm_engine_set_exit_node failed with rc=$rc")
            }
        }

        val startRc = VeilMeshNative.engineStart(handle)
        if (startRc != VeilMeshNative.VM_OK) {
            Log.e(TAG, "vm_engine_start failed with rc=$startRc")
            stopTunnel()
            stopSelf()
            return
        }

        val status = VeilMeshNative.engineStatusJson(handle)?.let { JSONObject(it) }
        val ipv4 = status?.optString("virtual_ipv4")?.takeIf { it.isNotBlank() } ?: "100.64.0.2"
        val ipv6 = status?.optString("virtual_ipv6")?.takeIf { it.isNotBlank() } ?: "fd00::2"

        val builder = Builder()
            .setSession("VeilMesh")
            .setMtu(DEFAULT_MTU)
            .addAddress(ipv4, 10)
            .addAddress(ipv6, 64)
            .addRoute("100.64.0.0", 10)
            .addRoute("fd00::", 8)

        tunInterface = builder.establish()
        Log.i(TAG, "VeilMesh TUN established: ipv4=$ipv4 ipv6=$ipv6")
    }

    private fun stopTunnel() {
        tunInterface?.runCatching { close() }
        tunInterface = null

        val handle = engineHandle
        engineHandle = 0L
        if (handle != 0L && VeilMeshNative.isLoaded) {
            VeilMeshNative.engineStop(handle)
            VeilMeshNative.engineFree(handle)
        }
    }

    override fun onRevoke() {
        stopTunnel()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopTunnel()
        super.onDestroy()
    }
}
