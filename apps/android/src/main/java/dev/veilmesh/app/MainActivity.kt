package dev.veilmesh.app

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView

/**
 * Minimal Activity skeleton for preparing and toggling VeilMeshVpnService.
 */
class MainActivity : Activity() {
    companion object {
        private const val REQ_VPN_PREPARE = 4001
    }

    private lateinit var statusText: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        statusText = TextView(this).apply {
            text = if (VeilMeshNative.isLoaded) {
                "VeilMesh Core Ready (libveilmesh_ffi.so loaded)"
            } else {
                "VeilMesh Core Not Loaded: ${VeilMeshNative.loadError ?: "unknown"}"
            }
            textSize = 16f
        }

        val startBtn = Button(this).apply {
            text = "Connect"
            setOnClickListener { requestStartVpn() }
        }

        val stopBtn = Button(this).apply {
            text = "Disconnect"
            setOnClickListener { stopVpn() }
        }

        val container = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 64, 48, 48)
            addView(statusText)
            addView(startBtn)
            addView(stopBtn)
        }
        setContentView(container)
    }

    private fun requestStartVpn() {
        val prepareIntent = VpnService.prepare(this)
        if (prepareIntent != null) {
            startActivityForResult(prepareIntent, REQ_VPN_PREPARE)
        } else {
            startVpn()
        }
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQ_VPN_PREPARE && resultCode == RESULT_OK) {
            startVpn()
        }
    }

    private fun startVpn() {
        val intent = Intent(this, VeilMeshVpnService::class.java).apply {
            action = VeilMeshVpnService.ACTION_START
        }
        startService(intent)
        statusText.text = "VeilMesh VPN starting..."
    }

    private fun stopVpn() {
        val intent = Intent(this, VeilMeshVpnService::class.java).apply {
            action = VeilMeshVpnService.ACTION_STOP
        }
        startService(intent)
        statusText.text = "VeilMesh VPN stopped."
    }
}
