package dev.veilmesh.app

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.Switch
import android.widget.TextView
import org.json.JSONObject

/**
 * Main Activity for configuring and toggling VeilMeshVpnService.
 */
class MainActivity : Activity() {
    companion object {
        private const val REQ_VPN_PREPARE = 4001
    }

    private lateinit var statusText: TextView
    private lateinit var memoryText: TextView
    private lateinit var joinUriInput: EditText
    private lateinit var exitNodeInput: EditText
    private lateinit var fullExitSwitch: Switch

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        statusText = TextView(this).apply {
            textSize = 16f
        }

        memoryText = TextView(this).apply {
            textSize = 13f
            setPadding(0, 12, 0, 24)
        }

        joinUriInput = EditText(this).apply {
            hint = "veilmesh://join?..."
            setSingleLine(true)
        }

        exitNodeInput = EditText(this).apply {
            hint = "Optional Exit Node ID (64-char hex)"
            setSingleLine(true)
        }

        fullExitSwitch = Switch(this).apply {
            text = "Route all traffic via exit node (0.0.0.0/0 & ::/0)"
            isChecked = false
            setPadding(0, 16, 0, 16)
        }

        val startBtn = Button(this).apply {
            text = "Connect"
            setOnClickListener { requestStartVpn() }
        }

        val stopBtn = Button(this).apply {
            text = "Disconnect"
            setOnClickListener { stopVpn() }
        }

        val refreshBtn = Button(this).apply {
            text = "Refresh Status"
            setOnClickListener { refreshReadout() }
        }

        val container = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 64, 48, 48)
            addView(statusText)
            addView(memoryText)
            addView(joinUriInput)
            addView(exitNodeInput)
            addView(fullExitSwitch)
            addView(startBtn)
            addView(stopBtn)
            addView(refreshBtn)
        }
        setContentView(container)
        refreshReadout()
    }

    override fun onResume() {
        super.onResume()
        refreshReadout()
    }

    private fun refreshReadout() {
        val loadedLabel = if (VeilMeshNative.isLoaded) {
            "Core Ready (libveilmesh_ffi.so loaded)"
        } else {
            "Core Not Loaded: ${VeilMeshNative.loadError ?: "unknown"}"
        }

        val stateLabel = when {
            VeilMeshVpnService.isRunning -> "Connected"
            !VeilMeshVpnService.lastError.isNullOrBlank() -> "Error: ${VeilMeshVpnService.lastError}"
            else -> "Disconnected"
        }

        val statusSummary = VeilMeshVpnService.lastStatusJson
            ?.let { runCatching { JSONObject(it) }.getOrNull() }
            ?.let { obj ->
                val v4 = obj.optString("virtual_ipv4", "")
                val v6 = obj.optString("virtual_ipv6", "")
                if (v4.isNotBlank() || v6.isNotBlank()) " | IP: $v4, $v6" else ""
            } ?: ""

        statusText.text = "$loadedLabel\nStatus: $stateLabel$statusSummary"

        val memRaw = VeilMeshVpnService.lastMemoryStatsJson
        memoryText.text = if (!memRaw.isNullOrBlank()) {
            val mem = runCatching { JSONObject(memRaw) }.getOrNull()
            val allocBytes = mem?.optLong("pool_allocated_bytes", 0L) ?: 0L
            val budgetBytes = mem?.optLong("pool_budget_bytes", 0L) ?: 0L
            val limitBytes = mem?.optLong("target_rss_limit_bytes", VeilMeshNative.TARGET_RSS_LIMIT_BYTES)
                ?: VeilMeshNative.TARGET_RSS_LIMIT_BYTES
            val allocKb = allocBytes / 1024L
            val budgetKb = budgetBytes / 1024L
            val limitMb = limitBytes / (1024L * 1024L)
            "Memory Pool: ${allocKb} KiB / ${budgetKb} KiB (Target RSS: <${limitMb} MiB)"
        } else {
            "Memory Target: <20 MiB RSS"
        }
    }

    private fun requestStartVpn() {
        val joinUri = joinUriInput.text.toString().trim()
        if (joinUri.isNotEmpty() && !joinUri.startsWith("veilmesh://join?")) {
            statusText.text = "Invalid join URI: expected prefix veilmesh://join?"
            return
        }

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
        val joinUri = joinUriInput.text.toString().trim()
        val exitNodeHex = exitNodeInput.text.toString().trim()
        val fullExit = fullExitSwitch.isChecked

        val intent = Intent(this, VeilMeshVpnService::class.java).apply {
            action = VeilMeshVpnService.ACTION_START
            if (joinUri.isNotEmpty()) {
                putExtra(VeilMeshVpnService.EXTRA_JOIN_URI, joinUri)
            }
            if (exitNodeHex.isNotEmpty()) {
                putExtra(VeilMeshVpnService.EXTRA_EXIT_NODE_HEX, exitNodeHex)
            }
            putExtra(VeilMeshVpnService.EXTRA_FULL_EXIT_ENABLED, fullExit)
        }
        startService(intent)
        statusText.text = "VeilMesh VPN starting..."
    }

    private fun stopVpn() {
        val intent = Intent(this, VeilMeshVpnService::class.java).apply {
            action = VeilMeshVpnService.ACTION_STOP
        }
        startService(intent)
        statusText.text = "Status: Disconnected"
    }
}
