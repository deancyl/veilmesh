package dev.veilmesh.app

import android.app.Activity
import android.content.Intent
import android.graphics.Color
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

        val bannerText = TextView(this).apply {
            text = "移动端实验版（底层数据面引擎接入中）"
            textSize = 14f
            setTextColor(Color.parseColor("#8A4B00"))
            setBackgroundColor(Color.parseColor("#FFF4E0"))
            setPadding(24, 18, 24, 18)
        }

        statusText = TextView(this).apply {
            textSize = 16f
            setPadding(0, 20, 0, 0)
        }

        memoryText = TextView(this).apply {
            textSize = 13f
            setPadding(0, 12, 0, 24)
        }

        val joinUriLabel = TextView(this).apply {
            text = "入网邀请码（从管理面板复制粘贴 veilmesh://join?...）"
            textSize = 14f
            setPadding(0, 8, 0, 4)
        }

        joinUriInput = EditText(this).apply {
            hint = "入网邀请码（从管理面板复制粘贴 veilmesh://join?...）"
            setSingleLine(true)
        }

        fullExitSwitch = Switch(this).apply {
            text = "所有上网流量走家里路由器（出口模式）"
            isChecked = false
            setPadding(0, 20, 0, 4)
        }

        val fullExitSubtitle = TextView(this).apply {
            text = "开启后，手机全部上网流量将经家里的 OpenWrt 路由器转发出去；关闭后立即恢复正常本地上网，仅访问家里内网设备。"
            textSize = 12f
            setTextColor(Color.parseColor("#666666"))
            setPadding(0, 0, 0, 16)
        }

        val exitNodeLabel = TextView(this).apply {
            text = "高级可选：手动指定出口节点 ID（留空则自动跟随管理员设置）"
            textSize = 13f
            setPadding(0, 8, 0, 4)
        }

        exitNodeInput = EditText(this).apply {
            hint = "高级可选：手动指定出口节点 ID（留空则自动跟随管理员设置）"
            setSingleLine(true)
        }

        val startBtn = Button(this).apply {
            text = "一键连接"
            setOnClickListener { requestStartVpn() }
        }

        val stopBtn = Button(this).apply {
            text = "断开连接"
            setOnClickListener { stopVpn() }
        }

        val refreshBtn = Button(this).apply {
            text = "刷新状态"
            setOnClickListener { refreshReadout() }
        }

        val container = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 64, 48, 48)
            addView(bannerText)
            addView(statusText)
            addView(memoryText)
            addView(joinUriLabel)
            addView(joinUriInput)
            addView(fullExitSwitch)
            addView(fullExitSubtitle)
            addView(exitNodeLabel)
            addView(exitNodeInput)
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
            "底层引擎已就绪（libveilmesh_ffi.so 已加载）"
        } else {
            "底层引擎未加载：${VeilMeshNative.loadError ?: "未知原因"}"
        }

        val stateLabel = when {
            VeilMeshVpnService.isRunning -> "已连接"
            !VeilMeshVpnService.lastError.isNullOrBlank() -> "连接异常：${VeilMeshVpnService.lastError}"
            else -> "未连接"
        }

        val statusSummary = VeilMeshVpnService.lastStatusJson
            ?.let { runCatching { JSONObject(it) }.getOrNull() }
            ?.let { obj ->
                val v4 = obj.optString("virtual_ipv4", "")
                val v6 = obj.optString("virtual_ipv6", "")
                if (v4.isNotBlank() || v6.isNotBlank()) " | 虚拟 IP：$v4, $v6" else ""
            } ?: ""

        statusText.text = "$loadedLabel\n当前状态：$stateLabel$statusSummary"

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
            "内存池占用：${allocKb} KiB / ${budgetKb} KiB（目标常驻内存：<${limitMb} MiB）"
        } else {
            "内存预算目标：<20 MiB 常驻内存"
        }
    }

    private fun requestStartVpn() {
        val joinUri = joinUriInput.text.toString().trim()
        if (joinUri.isNotEmpty() && !joinUri.startsWith("veilmesh://join?")) {
            statusText.text = "邀请码格式无效：请粘贴以 veilmesh://join? 开头的完整邀请码"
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
        statusText.text = "正在启动 VeilMesh 加密隧道..."
    }

    private fun stopVpn() {
        val intent = Intent(this, VeilMeshVpnService::class.java).apply {
            action = VeilMeshVpnService.ACTION_STOP
        }
        startService(intent)
        statusText.text = "当前状态：已断开连接"
    }
}
