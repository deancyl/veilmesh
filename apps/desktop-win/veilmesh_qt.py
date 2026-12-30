# -*- coding: utf-8 -*-
"""VeilMesh Native Windows Desktop Client (PySide6).

Zero-browser, dark-slate native Qt application for daily VeilMesh usage:
- Connection & path verdict header with anti-censorship capability pills
- Competing-TUN coexistence banner with one-click mesh-only switch
- Tab 1: 连接与入网 (veilmesh://join?... or VM1-... short code + Exit node control)
- Tab 2: 设备与路由 (live peers table + read-only routes summary + optional web admin link)
- Tab 3: 实时日志 (incremental append preserving selection + scroll pause + copy all + plain/JSON toggle)
- System Tray icon (VM badge), hide-on-close, single-instance QLocalServer
"""

from __future__ import annotations

from datetime import datetime
import json
from pathlib import Path
import sys
import threading
import webbrowser
from typing import Any, Callable, Dict, List, Optional

from PySide6.QtCore import (
    QByteArray,
    QObject,
    Qt,
    QTimer,
    Signal,
    Slot,
)
from PySide6.QtGui import (
    QAction,
    QColor,
    QFont,
    QIcon,
    QPainter,
    QPen,
    QPixmap,
    QTextCursor,
)
from PySide6.QtNetwork import QLocalServer, QLocalSocket
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QFrame,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSystemTrayIcon,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

try:
    from .client_api import (
        ApiError,
        DaemonManager,
        VeilMeshApiClient,
        encode_short_invite_code,
        export_sanitized_diagnostics,
        format_bytes,
        format_path_verdict,
        format_peer_vm_local_domain,
        is_admin,
        load_ui_settings,
        ping_peer_host,
        relaunch_as_admin,
        resolve_join_input,
        save_ui_settings,
    )
    from .qr_widget import QrCodeWidget
    from .topology_widget import MetricsSparklineWidget, TopologyCanvas
except ImportError:
    from client_api import (
        ApiError,
        DaemonManager,
        VeilMeshApiClient,
        encode_short_invite_code,
        export_sanitized_diagnostics,
        format_bytes,
        format_path_verdict,
        format_peer_vm_local_domain,
        is_admin,
        load_ui_settings,
        ping_peer_host,
        relaunch_as_admin,
        resolve_join_input,
        save_ui_settings,
    )
    from qr_widget import QrCodeWidget
    from topology_widget import MetricsSparklineWidget, TopologyCanvas

SINGLE_INSTANCE_KEY = "veilmesh-qt-client-v1"
DEFAULT_API_PORT = 18920
POLL_INTERVAL_MS = 2500

DARK_SLATE_QSS = """
QMainWindow, QWidget {
    background-color: #0f172a;
    color: #e2e8f0;
    font-family: "Microsoft YaHei UI", "Segoe UI", sans-serif;
    font-size: 13px;
}
QFrame#HeaderCard, QFrame#VerdictBanner, QFrame#CoexistBanner, QFrame#MetricCard, QGroupBox {
    background-color: #1e293b;
    border: 1px solid #334155;
    border-radius: 8px;
}
QGroupBox {
    margin-top: 12px;
    padding: 12px 10px 10px 10px;
    font-weight: 600;
    color: #f1f5f9;
}
QGroupBox::title {
    subcontrol-origin: margin;
    left: 12px;
    padding: 0 6px;
}
QLabel#AppTitle {
    font-size: 18px;
    font-weight: 700;
    color: #f8fafc;
}
QLabel#MetricTitle {
    font-size: 11px;
    color: #94a3b8;
}
QLabel#MetricValue {
    font-size: 15px;
    font-weight: 600;
    color: #f8fafc;
}
QLabel.badge {
    border-radius: 10px;
    padding: 3px 10px;
    font-size: 11px;
    font-weight: 600;
}
QLabel[variant="ok"] {
    background-color: #064e3b;
    color: #6ee7b7;
    border: 1px solid #059669;
}
QLabel[variant="warn"] {
    background-color: #451a03;
    color: #fcd34d;
    border: 1px solid #d97706;
}
QLabel[variant="danger"] {
    background-color: #450a0a;
    color: #fca5a5;
    border: 1px solid #dc2626;
}
QLabel[variant="info"] {
    background-color: #0c4a6e;
    color: #7dd3fc;
    border: 1px solid #0284c7;
}
QLabel[variant="neutral"] {
    background-color: #1e293b;
    color: #94a3b8;
    border: 1px solid #475569;
}
QFrame#VerdictBanner[variant="ok"] {
    background-color: #052e16;
    border: 1px solid #16a34a;
}
QFrame#VerdictBanner[variant="warn"] {
    background-color: #451a03;
    border: 1px solid #d97706;
}
QFrame#VerdictBanner[variant="neutral"] {
    background-color: #1e293b;
    border: 1px solid #475569;
}
QFrame#CoexistBanner[variant="warn"] {
    background-color: #451a03;
    border: 1px solid #d97706;
}
QFrame#CoexistBanner[variant="danger"] {
    background-color: #450a0a;
    border: 1px solid #dc2626;
}
QPlainTextEdit, QComboBox, QTableWidget {
    background-color: #0b1220;
    color: #e2e8f0;
    border: 1px solid #334155;
    border-radius: 6px;
    padding: 5px 8px;
}
QPlainTextEdit:focus, QComboBox:focus {
    border: 1px solid #38bdf8;
}
QPushButton {
    background-color: #334155;
    color: #f1f5f9;
    border: 1px solid #475569;
    border-radius: 6px;
    padding: 6px 14px;
    font-weight: 600;
}
QPushButton:hover {
    background-color: #475569;
}
QPushButton:disabled {
    background-color: #1e293b;
    color: #64748b;
    border-color: #334155;
}
QPushButton#PrimaryButton {
    background-color: #0284c7;
    border-color: #38bdf8;
    color: #ffffff;
}
QPushButton#PrimaryButton:hover {
    background-color: #0369a1;
}
QPushButton#WarnButton {
    background-color: #b45309;
    border-color: #f59e0b;
    color: #ffffff;
}
QPushButton#WarnButton:hover {
    background-color: #92400e;
}
QPushButton#DangerButton {
    background-color: #991b1b;
    border-color: #dc2626;
    color: #ffffff;
}
QPushButton#DangerButton:hover {
    background-color: #7f1d1d;
}
QTabWidget::pane {
    border: 1px solid #334155;
    border-radius: 8px;
    background-color: #0f172a;
    top: -1px;
}
QTabBar::tab {
    background-color: #1e293b;
    color: #94a3b8;
    border: 1px solid #334155;
    border-bottom: none;
    padding: 7px 16px;
    margin-right: 4px;
    border-top-left-radius: 6px;
    border-top-right-radius: 6px;
}
QTabBar::tab:selected {
    background-color: #0f172a;
    color: #38bdf8;
    border-bottom: 2px solid #38bdf8;
}
QHeaderView::section {
    background-color: #1e293b;
    color: #cbd5e1;
    border: none;
    border-bottom: 1px solid #334155;
    padding: 6px;
    font-weight: 600;
}
QCheckBox {
    spacing: 8px;
    color: #e2e8f0;
}
"""


def create_vm_icon(size: int = 64) -> QIcon:
    """Create a crisp programmatic 'VM' tray/window icon."""
    pixmap = QPixmap(size, size)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)

    painter.setBrush(QColor("#0ea5e9"))
    painter.setPen(QPen(QColor("#38bdf8"), max(1, size // 24)))
    margin = max(2, size // 16)
    radius = max(6, size // 5)
    painter.drawRoundedRect(margin, margin, size - margin * 2, size - margin * 2, radius, radius)

    font = QFont("Segoe UI", max(10, int(size * 0.36)), QFont.Weight.Bold)
    painter.setFont(font)
    painter.setPen(QColor("#0f172a"))
    painter.drawText(pixmap.rect(), Qt.AlignmentFlag.AlignCenter, "VM")
    painter.end()
    return QIcon(pixmap)


def _repolish(widget: QWidget) -> None:
    style = widget.style()
    style.unpolish(widget)
    style.polish(widget)
    widget.update()


class _WorkerSignals(QObject):
    poll_done = Signal(dict)
    action_done = Signal(str, bool, str)
    log_line = Signal(str)


class VeilMeshMainWindow(QMainWindow):
    """Main native Qt window for VeilMesh Windows client."""

    def __init__(
        self,
        daemon_manager: Optional[DaemonManager] = None,
        api_client: Optional[VeilMeshApiClient] = None,
        auto_start: bool = True,
        enable_tray: bool = True,
        parent: Optional[QWidget] = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle("VeilMesh 隐蔽组网客户端")
        self.resize(960, 720)
        self.setMinimumSize(820, 620)
        self.setStyleSheet(DARK_SLATE_QSS)

        self._vm_icon = create_vm_icon(64)
        self.setWindowIcon(self._vm_icon)

        self.daemon = daemon_manager or DaemonManager(port=DEFAULT_API_PORT)
        self.api = api_client or self.daemon.api
        self._auto_start = auto_start
        self._admin_mode = is_admin()
        self._allow_quit = False
        self._poll_in_flight = False
        self._raw_log_mode = False
        self._last_status: Dict[str, Any] = {}
        self._last_routes: Any = None
        self._peers_snapshot: List[Dict[str, Any]] = []
        self._log_entries: List[str] = []
        self._exit_user_touched = False
        self._ui_settings: Dict[str, Any] = load_ui_settings(self.daemon.data_dir)
        self._saved_exit_node: str = str(self._ui_settings.get("last_exit_node") or "direct")
        self._saved_apply_routes: bool = bool(self._ui_settings.get("apply_routes", False))
        self._last_network_name: str = str(self._ui_settings.get("last_network_name") or "")

        self._signals = _WorkerSignals()
        self._signals.poll_done.connect(self._on_poll_done)
        self._signals.action_done.connect(self._on_action_done)
        self._signals.log_line.connect(self.append_log)

        self._build_ui()
        self._restore_ui_settings()
        self._tray: Optional[QSystemTrayIcon] = None
        if enable_tray and QSystemTrayIcon.isSystemTrayAvailable():
            self._build_tray()

        self._poll_timer = QTimer(self)
        self._poll_timer.setInterval(POLL_INTERVAL_MS)
        self._poll_timer.timeout.connect(self._trigger_poll)

        self.append_log("VeilMesh 原生桌面客户端已启动。")
        if self._admin_mode:
            self.append_log("权限模式：管理员模式（支持 WinTUN 虚拟网卡与系统出口路由）。")
        else:
            self.append_log("权限模式：普通权限 · 仅 API 模式（如需创建虚拟网卡请以管理员身份运行）。")

        if self._auto_start:
            QTimer.singleShot(150, self._bootstrap_daemon_async)
            self._poll_timer.start()

    # ------------------------------------------------------------------
    # UI Construction
    # ------------------------------------------------------------------

    def _make_badge(self, text: str, variant: str = "neutral") -> QLabel:
        lbl = QLabel(text)
        lbl.setProperty("class", "badge")
        lbl.setProperty("variant", variant)
        lbl.setStyleSheet(
            "border-radius: 10px; padding: 3px 10px; font-size: 11px; font-weight: 600;"
        )
        return lbl

    def _set_badge(self, lbl: QLabel, text: str, variant: str) -> None:
        lbl.setText(text)
        lbl.setProperty("variant", variant)
        _repolish(lbl)

    def _make_metric_card(self, title: str, initial: str = "—") -> tuple[QFrame, QLabel]:
        frame = QFrame()
        frame.setObjectName("MetricCard")
        layout = QVBoxLayout(frame)
        layout.setContentsMargins(12, 8, 12, 8)
        layout.setSpacing(2)
        t = QLabel(title)
        t.setObjectName("MetricTitle")
        v = QLabel(initial)
        v.setObjectName("MetricValue")
        v.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        layout.addWidget(t)
        layout.addWidget(v)
        return frame, v

    def _build_ui(self) -> None:
        central = QWidget()
        self.setCentralWidget(central)
        root = QVBoxLayout(central)
        root.setContentsMargins(14, 12, 14, 12)
        root.setSpacing(10)

        # Header card
        header = QFrame()
        header.setObjectName("HeaderCard")
        hl = QHBoxLayout(header)
        hl.setContentsMargins(14, 10, 14, 10)
        hl.setSpacing(10)

        icon_lbl = QLabel()
        icon_lbl.setPixmap(self._vm_icon.pixmap(36, 36))
        hl.addWidget(icon_lbl)

        title_col = QVBoxLayout()
        title_col.setSpacing(1)
        title_lbl = QLabel("VeilMesh 隐蔽组网")
        title_lbl.setObjectName("AppTitle")
        sub_lbl = QLabel("零浏览器原生桌面客户端 · 本地 API: " + self.api.base_url)
        sub_lbl.setStyleSheet("color: #94a3b8; font-size: 11px;")
        title_col.addWidget(title_lbl)
        title_col.addWidget(sub_lbl)
        hl.addLayout(title_col, 1)

        self.badge_conn = self._make_badge("连接中…", "neutral")
        self.badge_admin = self._make_badge(
            "管理员模式" if self._admin_mode else "普通权限 · 仅API模式",
            "ok" if self._admin_mode else "warn",
        )
        hl.addWidget(self.badge_conn)
        hl.addWidget(self.badge_admin)

        self.btn_elevate = QPushButton("启用虚拟网卡（提权重启）")
        self.btn_elevate.setObjectName("WarnButton")
        self.btn_elevate.setToolTip("以管理员权限重启客户端，以创建 WinTUN 虚拟网卡与系统路由")
        self.btn_elevate.clicked.connect(self._on_elevate_clicked)
        self.btn_elevate.setVisible(not self._admin_mode)
        hl.addWidget(self.btn_elevate)

        self.btn_refresh = QPushButton("刷新")
        self.btn_refresh.clicked.connect(self._trigger_poll)
        hl.addWidget(self.btn_refresh)
        self.btn_quit = QPushButton("彻底退出")
        self.btn_quit.setObjectName("DangerButton")
        self.btn_quit.setToolTip("退出客户端并强制停止后台 veilmesh-daemon 服务")
        self.btn_quit.clicked.connect(self.quit_with_daemon)
        hl.addWidget(self.btn_quit)
        root.addWidget(header)

        # Path verdict banner
        self.verdict_frame = QFrame()
        self.verdict_frame.setObjectName("VerdictBanner")
        self.verdict_frame.setProperty("variant", "neutral")
        vl = QVBoxLayout(self.verdict_frame)
        vl.setContentsMargins(12, 9, 12, 9)
        vl.setSpacing(6)
        self.lbl_verdict = QLabel("尚未发现对端，请先粘贴邀请码入网或检查打洞服务")
        self.lbl_verdict.setWordWrap(True)
        self.lbl_verdict.setStyleSheet("font-size: 13px; font-weight: 600;")
        vl.addWidget(self.lbl_verdict)

        pills_layout = QHBoxLayout()
        pills_layout.setSpacing(6)
        self.cap_pills: Dict[str, QLabel] = {}
        for pid, default_label in (
            ("obf_udp", "ObfUDP v3 · 已启用"),
            ("pq_kem", "ML-KEM-768 · 已就绪"),
            ("action_tree", "ActionTree · 待探测"),
            ("udp_hop", "udphop · 未开启"),
            ("peer_relay", "Peer Relay · 待命"),
        ):
            pill = self._make_badge(default_label, "neutral")
            self.cap_pills[pid] = pill
            pills_layout.addWidget(pill)
        pills_layout.addStretch(1)
        vl.addLayout(pills_layout)
        root.addWidget(self.verdict_frame)

        # Competing-TUN coexistence banner (hidden when clean)
        self.coexist_frame = QFrame()
        self.coexist_frame.setObjectName("CoexistBanner")
        self.coexist_frame.setProperty("variant", "warn")
        self.coexist_frame.setVisible(False)
        cl = QHBoxLayout(self.coexist_frame)
        cl.setContentsMargins(12, 8, 12, 8)
        cl.setSpacing(10)
        self.lbl_coexist = QLabel("")
        self.lbl_coexist.setWordWrap(True)
        cl.addWidget(self.lbl_coexist, 1)
        self.btn_coexist_mesh = QPushButton("切回仅组网（和平共存）")
        self.btn_coexist_mesh.setObjectName("WarnButton")
        self.btn_coexist_mesh.clicked.connect(self._switch_to_mesh_only)
        cl.addWidget(self.btn_coexist_mesh)
        root.addWidget(self.coexist_frame)

        # Status metric cards
        metrics_grid = QGridLayout()
        metrics_grid.setSpacing(8)
        c_v4, self.lbl_ipv4 = self._make_metric_card("虚拟 IPv4")
        c_v6, self.lbl_ipv6 = self._make_metric_card("虚拟 IPv6")
        c_rtt, self.lbl_rtt = self._make_metric_card("当前延迟 (RTT)")
        c_tx, self.lbl_tx = self._make_metric_card("已发送 (TX)")
        c_rx, self.lbl_rx = self._make_metric_card("已接收 (RX)")
        metrics_grid.addWidget(c_v4, 0, 0)
        metrics_grid.addWidget(c_v6, 0, 1)
        metrics_grid.addWidget(c_rtt, 0, 2)
        metrics_grid.addWidget(c_tx, 0, 3)
        metrics_grid.addWidget(c_rx, 0, 4)
        root.addLayout(metrics_grid)

        # Tabs
        self.tabs = QTabWidget()
        self.tabs.addTab(self._build_join_tab(), "连接与入网")
        self.tabs.addTab(self._build_topology_tab(), "拓扑与监控")
        self.tabs.addTab(self._build_peers_tab(), "设备与路由")
        self.tabs.addTab(self._build_logs_tab(), "实时日志")
        root.addWidget(self.tabs, 1)

    def _build_join_tab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(12)

        join_box = QGroupBox("加入网络（支持 veilmesh://join?... 链接或 VM1-... 短邀请码）")
        jl = QVBoxLayout(join_box)
        jl.setSpacing(8)

        self.input_join = QPlainTextEdit()
        self.input_join.setPlaceholderText("在此粘贴 veilmesh://join?... 或 VM1-... 短邀请码")
        self.input_join.setFixedHeight(64)
        self.input_join.textChanged.connect(self._on_join_text_changed)
        jl.addWidget(self.input_join)

        preview_row = QHBoxLayout()
        preview_row.setSpacing(10)

        preview_text_col = QVBoxLayout()
        preview_text_col.setSpacing(6)
        self.lbl_join_preview = QLabel("粘贴邀请码后将在此处实时解析并显示预览信息。")
        self.lbl_join_preview.setWordWrap(True)
        self.lbl_join_preview.setMinimumHeight(40)
        self.lbl_join_preview.setStyleSheet(
            "background-color: #0b1220; border: 1px solid #334155; border-radius: 6px; padding: 8px; color: #cbd5e1;"
        )
        preview_text_col.addWidget(self.lbl_join_preview, 1)

        self.lbl_short_code_preview = QLabel("")
        self.lbl_short_code_preview.setWordWrap(True)
        self.lbl_short_code_preview.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.lbl_short_code_preview.setVisible(False)
        self.lbl_short_code_preview.setStyleSheet(
            "background-color: #0b1220; border: 1px solid #334155; border-radius: 6px; padding: 6px 8px; "
            "color: #7dd3fc; font-family: Consolas, monospace; font-size: 11px;"
        )
        preview_text_col.addWidget(self.lbl_short_code_preview)

        self.qr_widget = QrCodeWidget(target_size=148)
        self.qr_widget.setVisible(False)

        preview_row.addLayout(preview_text_col, 1)
        preview_row.addWidget(self.qr_widget, 0, Qt.AlignmentFlag.AlignTop)
        jl.addLayout(preview_row)

        jbtn_row = QHBoxLayout()
        self.btn_join_submit = QPushButton("确认并加入网络")
        self.btn_join_submit.setObjectName("PrimaryButton")
        self.btn_join_submit.clicked.connect(self._on_join_submit)
        self.btn_join_clear = QPushButton("清空")
        self.btn_join_clear.clicked.connect(self._on_join_clear)
        self.lbl_join_status = QLabel("")
        self.lbl_join_status.setWordWrap(True)
        jbtn_row.addWidget(self.btn_join_submit)
        jbtn_row.addWidget(self.btn_join_clear)
        jbtn_row.addWidget(self.lbl_join_status, 1)
        jl.addLayout(jbtn_row)
        layout.addWidget(join_box)

        exit_box = QGroupBox("出口节点与系统路由")
        el = QVBoxLayout(exit_box)
        el.setSpacing(8)

        row1 = QHBoxLayout()
        row1.addWidget(QLabel("上网出口："))
        self.combo_exit = QComboBox()
        self.combo_exit.addItem("仅设备互通（直连）", "direct")
        self.combo_exit.currentIndexChanged.connect(self._on_exit_selection_changed)
        row1.addWidget(self.combo_exit, 1)
        el.addLayout(row1)

        self.chk_apply_routes = QCheckBox("同时接管系统路由（全流量走所选出口节点）")
        self.chk_apply_routes.setEnabled(False)
        self.chk_apply_routes.stateChanged.connect(lambda: setattr(self, "_exit_user_touched", True))
        el.addWidget(self.chk_apply_routes)

        erow = QHBoxLayout()
        self.btn_apply_exit = QPushButton("应用出口设置")
        self.btn_apply_exit.setObjectName("PrimaryButton")
        self.btn_apply_exit.clicked.connect(self._on_apply_exit)
        self.lbl_exit_status = QLabel("当前：仅设备互通（直连）")
        self.lbl_exit_status.setWordWrap(True)
        self.lbl_exit_status.setStyleSheet("color: #94a3b8;")
        erow.addWidget(self.btn_apply_exit)
        erow.addWidget(self.lbl_exit_status, 1)
        el.addLayout(erow)

        layout.addWidget(exit_box)
        layout.addStretch(1)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setWidget(page)
        return scroll

    def _build_topology_tab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(10)

        self.topology_canvas = TopologyCanvas()
        self.metrics_sparkline = MetricsSparklineWidget()
        layout.addWidget(self.topology_canvas, 3)
        layout.addWidget(self.metrics_sparkline, 2)
        return page

    def _build_peers_tab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(10)

        peer_ctrl = QHBoxLayout()
        self.btn_copy_domain = QPushButton("复制 *.vm.local 域名")
        self.btn_copy_domain.clicked.connect(self._on_copy_peer_domain)
        self.btn_ping_peer = QPushButton("一键 Ping 测速")
        self.btn_ping_peer.clicked.connect(self._on_ping_selected_peer)
        self.lbl_peer_action_status = QLabel("选中上方设备后可复制内网域名或执行 Ping 测速")
        self.lbl_peer_action_status.setStyleSheet("color: #94a3b8;")
        peer_ctrl.addWidget(self.btn_copy_domain)
        peer_ctrl.addWidget(self.btn_ping_peer)
        peer_ctrl.addWidget(self.lbl_peer_action_status, 1)

        self.table_peers = QTableWidget(0, 6)
        self.table_peers.setHorizontalHeaderLabels(["设备名称", "节点 ID", "虚拟 IPv4", "角色", "延迟 (RTT)", "状态"])
        self.table_peers.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.table_peers.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table_peers.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        layout.addWidget(self.table_peers, 2)
        layout.addLayout(peer_ctrl)

        route_box = QGroupBox("当前路由表摘要（只读）")
        rl = QVBoxLayout(route_box)
        self.txt_routes = QPlainTextEdit()
        self.txt_routes.setReadOnly(True)
        self.txt_routes.setMaximumHeight(140)
        self.txt_routes.setPlaceholderText("尚未获取路由信息…")
        rl.addWidget(self.txt_routes)
        layout.addWidget(route_box, 1)

        bottom = QHBoxLayout()
        bottom.addStretch(1)
        self.btn_open_admin = QPushButton("打开网页高级管理台")
        self.btn_open_admin.clicked.connect(self._open_admin_panel)
        bottom.addWidget(self.btn_open_admin)
        layout.addLayout(bottom)
        return page

    def _build_logs_tab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(8)

        ctrl = QHBoxLayout()
        self.chk_pause_scroll = QCheckBox("暂停滚底")
        self.btn_copy_logs = QPushButton("一键复制全部日志")
        self.btn_copy_logs.clicked.connect(self._copy_all_logs)
        self.btn_toggle_raw = QPushButton("切换：原始状态 JSON")
        self.btn_toggle_raw.clicked.connect(self._toggle_log_mode)
        self.btn_export_diag = QPushButton("导出脱敏诊断包")
        self.btn_export_diag.clicked.connect(self._on_export_diagnostics)
        ctrl.addWidget(self.chk_pause_scroll)
        ctrl.addWidget(self.btn_copy_logs)
        ctrl.addWidget(self.btn_toggle_raw)
        ctrl.addWidget(self.btn_export_diag)
        ctrl.addStretch(1)
        layout.addLayout(ctrl)

        self.lbl_diag_path = QLabel("")
        self.lbl_diag_path.setWordWrap(True)
        self.lbl_diag_path.setVisible(False)
        self.lbl_diag_path.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.lbl_diag_path.setStyleSheet("color: #6ee7b7; font-size: 11px;")
        layout.addWidget(self.lbl_diag_path)

        self.txt_logs = QPlainTextEdit()
        self.txt_logs.setReadOnly(True)
        self.txt_logs.setFont(QFont("Consolas", 10))
        layout.addWidget(self.txt_logs, 1)
        return page

    def _build_tray(self) -> None:
        tray = QSystemTrayIcon(self._vm_icon, self)
        tray.setToolTip("VeilMesh 隐蔽组网客户端")

        menu = QMenu()
        act_show = QAction("显示主窗口", self)
        act_show.triggered.connect(self.bring_to_front)
        act_mesh = QAction("切回仅组网", self)
        act_mesh.triggered.connect(self._switch_to_mesh_only)
        act_restart = QAction("重启后台服务", self)
        act_restart.triggered.connect(self._restart_daemon_async)
        act_admin = QAction("打开高级管理台", self)
        act_admin.triggered.connect(self._open_admin_panel)
        act_quit = QAction("退出 VeilMesh（含后台服务）", self)
        act_quit.triggered.connect(self.quit_with_daemon)

        menu.addAction(act_show)
        menu.addAction(act_mesh)
        menu.addAction(act_restart)
        menu.addAction(act_admin)
        menu.addSeparator()
        menu.addAction(act_quit)

        tray.setContextMenu(menu)
        tray.activated.connect(self._on_tray_activated)
        tray.show()
        self._tray = tray

    # ------------------------------------------------------------------
    # Window / Tray Lifecycle
    # ------------------------------------------------------------------

    @Slot()
    def bring_to_front(self) -> None:
        self.showNormal()
        self.raise_()
        self.activateWindow()

    def _on_tray_activated(self, reason: QSystemTrayIcon.ActivationReason) -> None:
        if reason in (
            QSystemTrayIcon.ActivationReason.Trigger,
            QSystemTrayIcon.ActivationReason.DoubleClick,
        ):
            self.bring_to_front()

    def _restore_ui_settings(self) -> None:
        geom_b64 = str(self._ui_settings.get("window_geometry") or "")
        if geom_b64:
            try:
                self.restoreGeometry(QByteArray.fromBase64(geom_b64.encode("ascii")))
            except Exception:
                pass
        if self._saved_apply_routes:
            self.chk_apply_routes.setChecked(True)
        if self._last_network_name:
            self.lbl_join_status.setText(f"上次加入：{self._last_network_name}")
            self.lbl_join_status.setStyleSheet("color: #94a3b8;")

    def _persist_ui_settings(self) -> None:
        try:
            geom_b64 = bytes(self.saveGeometry().toBase64()).decode("ascii")
        except Exception:
            geom_b64 = str(self._ui_settings.get("window_geometry") or "")
        self._ui_settings = {
            "last_network_name": self._last_network_name,
            "last_exit_node": str(self.combo_exit.currentData() or self._saved_exit_node or "direct"),
            "apply_routes": bool(self.chk_apply_routes.isChecked()),
            "window_geometry": geom_b64,
        }
        try:
            save_ui_settings(self.daemon.data_dir, self._ui_settings)
        except OSError:
            pass

    def closeEvent(self, event: Any) -> None:
        self._persist_ui_settings()
        if not self._allow_quit and self._tray is not None and self._tray.isVisible():
            event.ignore()
            self.hide()
            self._tray.showMessage(
                "VeilMesh",
                "客户端已最小化到系统托盘，后台服务继续运行。",
                QSystemTrayIcon.MessageIcon.Information,
                2000,
            )
            return
        self._poll_timer.stop()
        event.accept()

    @Slot()
    def quit_with_daemon(self) -> None:
        self._persist_ui_settings()
        self._allow_quit = True
        self._poll_timer.stop()
        self.append_log("正在彻底退出 VeilMesh 并强制停止后台服务…")
        self.daemon.stop_managed_daemon(log_fn=self.append_log, force_all=True)
        if self._tray is not None:
            self._tray.hide()
        app = QApplication.instance()
        if app is not None:
            app.quit()

    # ------------------------------------------------------------------
    # Logging (incremental append; never wipes selection)
    # ------------------------------------------------------------------

    @Slot(str)
    def append_log(self, message: str) -> None:
        ts = datetime.now().strftime("%H:%M:%S")
        line = f"[{ts}] {message}"
        self._log_entries.append(line)
        if len(self._log_entries) > 1000:
            self._log_entries = self._log_entries[-1000:]
        if self._raw_log_mode:
            return
        self._append_line_preserving_selection(line)

    def _append_line_preserving_selection(self, line: str) -> None:
        cursor = self.txt_logs.textCursor()
        has_selection = cursor.hasSelection()
        sb = self.txt_logs.verticalScrollBar()
        at_bottom = sb.value() >= max(0, sb.maximum() - 8)
        prev_scroll = sb.value()

        if has_selection or self.chk_pause_scroll.isChecked() or not at_bottom:
            # Append without disturbing user selection or scroll position.
            end_cursor = QTextCursor(self.txt_logs.document())
            end_cursor.movePosition(QTextCursor.MoveOperation.End)
            if self.txt_logs.document().characterCount() > 1:
                end_cursor.insertText("\n" + line)
            else:
                end_cursor.insertText(line)
            sb.setValue(prev_scroll)
        else:
            self.txt_logs.appendPlainText(line)
            sb.setValue(sb.maximum())

    def _copy_all_logs(self) -> None:
        QApplication.clipboard().setText(self.txt_logs.toPlainText())
        self.append_log("已复制全部日志到剪贴板。")

    def _toggle_log_mode(self) -> None:
        self._raw_log_mode = not self._raw_log_mode
        if self._raw_log_mode:
            self.btn_toggle_raw.setText("切换：大白话日志")
            self.txt_logs.setPlainText(
                json.dumps(self._last_status or {}, ensure_ascii=False, indent=2)
            )
        else:
            self.btn_toggle_raw.setText("切换：原始状态 JSON")
            self.txt_logs.setPlainText("\n".join(self._log_entries))
            if not self.chk_pause_scroll.isChecked():
                sb = self.txt_logs.verticalScrollBar()
                sb.setValue(sb.maximum())

    # ------------------------------------------------------------------
    # Background Daemon & Polling
    # ------------------------------------------------------------------

    def _run_bg(self, fn: Callable[[], None]) -> None:
        t = threading.Thread(target=fn, daemon=True)
        t.start()

    def _bootstrap_daemon_async(self) -> None:
        def job() -> None:
            ok, msg = self.daemon.start_daemon(log_fn=self._signals.log_line.emit)
            self._signals.action_done.emit("daemon_start", ok, msg)

        self._run_bg(job)

    def _restart_daemon_async(self) -> None:
        self.append_log("正在重启 VeilMesh 后台服务…")

        def job() -> None:
            ok, msg = self.daemon.restart_daemon(log_fn=self._signals.log_line.emit)
            self._signals.action_done.emit("daemon_restart", ok, msg)

        self._run_bg(job)

    @Slot()
    def _trigger_poll(self) -> None:
        if self._poll_in_flight:
            return
        self._poll_in_flight = True

        def job() -> None:
            result: Dict[str, Any] = {"ok": False, "status": {}, "routes": None, "error": ""}
            try:
                health = self.api.get_health(timeout=2.0)
                status = self.api.get_status(timeout=2.5)
                routes = None
                try:
                    routes = self.api.get_routes(timeout=2.0)
                except ApiError:
                    routes = None
                result["ok"] = True
                result["health"] = health
                result["status"] = status
                result["routes"] = routes
            except ApiError as exc:
                result["error"] = str(exc)
            except Exception as exc:
                result["error"] = str(exc)
            self._signals.poll_done.emit(result)

        self._run_bg(job)

    @Slot(dict)
    def _on_poll_done(self, result: Dict[str, Any]) -> None:
        self._poll_in_flight = False
        if not result.get("ok"):
            self._set_badge(self.badge_conn, "未连接本地服务", "warn")
            return

        status = result.get("status") if isinstance(result.get("status"), dict) else {}
        self._last_status = status
        self._last_routes = result.get("routes")

        rdv = status.get("rendezvous_connected")
        if rdv is True:
            self._set_badge(self.badge_conn, "已连接 · 打洞在线", "ok")
        else:
            self._set_badge(self.badge_conn, "已连接本地服务", "ok")

        self.apply_status(status, self._last_routes)
        if self._raw_log_mode:
            sb = self.txt_logs.verticalScrollBar()
            prev = sb.value()
            self.txt_logs.setPlainText(json.dumps(status, ensure_ascii=False, indent=2))
            if self.chk_pause_scroll.isChecked():
                sb.setValue(prev)

    def apply_status(self, status: Dict[str, Any], routes: Any = None) -> None:
        """Update all header cards, verdict banner, peers table, and exit selector."""
        diag = format_path_verdict(status)
        self.lbl_verdict.setText(diag["verdict"])
        self.verdict_frame.setProperty("variant", diag["verdict_variant"])
        _repolish(self.verdict_frame)

        for pill_data in diag["pills"]:
            pid = pill_data["id"]
            if pid in self.cap_pills:
                self._set_badge(self.cap_pills[pid], pill_data["label"], pill_data["variant"])

        # Competing TUN banner
        if diag["competing_tun_detected"]:
            coex_mode = diag["coexistence_mode"]
            self.coexist_frame.setProperty("variant", "danger" if coex_mode == "exit_conflict" else "warn")
            _repolish(self.coexist_frame)
            routes_text = ""
            if diag["competing_tun_routes"]:
                shown = diag["competing_tun_routes"][:3]
                total = len(diag["competing_tun_routes"])
                suffix = f" 等共 {total} 条" if total > 3 else ""
                routes_text = f"\n冲突路由：{' · '.join(shown)}{suffix}"
            self.lbl_coexist.setText(diag["coexistence_hint"] + routes_text)
            self.coexist_frame.setVisible(True)
        else:
            self.coexist_frame.setVisible(False)

        peers = status.get("peers") if isinstance(status.get("peers"), list) else []
        active_peer = next(
            (p for p in peers if isinstance(p, dict) and p.get("online")),
            peers[0] if peers and isinstance(peers[0], dict) else None,
        )
        v4 = status.get("virtual_ipv4") or status.get("ipv4") or (active_peer.get("ipv4") if active_peer else None) or "—"
        v6 = status.get("virtual_ipv6") or status.get("ipv6") or (active_peer.get("ipv6") if active_peer else None) or "—"
        self.lbl_ipv4.setText(str(v4))
        self.lbl_ipv6.setText(str(v6))
        self.lbl_rtt.setText(f"{round(diag['rtt_ms'])} ms" if diag["rtt_ms"] is not None else "—")
        self.lbl_tx.setText(format_bytes(status.get("tx_bytes")))
        self.lbl_rx.setText(format_bytes(status.get("rx_bytes")))

        # Refresh Exit selector without clobbering user's active selection
        prev_val = self.combo_exit.currentData()
        self.combo_exit.blockSignals(True)
        self.combo_exit.clear()
        self.combo_exit.addItem("仅设备互通（直连）", "direct")
        seen = {"direct"}
        for p in peers:
            if not isinstance(p, dict):
                continue
            nid = str(p.get("node_id") or "").lower()
            if not nid or nid in seen:
                continue
            seen.add(nid)
            name = str(p.get("name") or nid[:8])
            self.combo_exit.addItem(f"{name} ({nid[:8]}…)", nid)
        target_val = prev_val if prev_val in seen else (str(status.get("default_exit_node") or "direct").lower())
        idx = self.combo_exit.findData(target_val if target_val in seen else "direct")
        self.combo_exit.setCurrentIndex(max(0, idx))
        self.combo_exit.blockSignals(False)
        self._on_exit_selection_changed()

        default_exit = status.get("default_exit_node")
        if default_exit:
            self.lbl_exit_status.setText(f"当前：走指定出口（{str(default_exit)[:12]}…）")
        else:
            self.lbl_exit_status.setText("当前：仅设备互通（直连）")

        # Update peers table
        self._peers_snapshot = [p for p in peers if isinstance(p, dict)]
        self.table_peers.setRowCount(len(peers))
        for row, p in enumerate(peers):
            if not isinstance(p, dict):
                continue
            nid = str(p.get("node_id") or "")
            name = str(p.get("name") or (nid[:8] if nid else "未命名"))
            pv4 = str(p.get("virtual_ipv4") or p.get("ipv4") or "—")
            roles = ", ".join(p.get("roles", [])) if isinstance(p.get("roles"), list) else "—"
            rtt = p.get("rtt_ms")
            rtt_str = f"{round(rtt)} ms" if isinstance(rtt, (int, float)) else "—"
            online_str = "在线" if p.get("online") else "离线"
            for col, val in enumerate((name, nid[:16] + ("…" if len(nid) > 16 else ""), pv4, roles, rtt_str, online_str)):
                self.table_peers.setItem(row, col, QTableWidgetItem(val))

        # Update topology & sparkline charts
        self.topology_canvas.update_topology(status)
        self.metrics_sparkline.push_sample(
            diag["rtt_ms"],
            status.get("tx_bytes"),
            status.get("rx_bytes"),
        )

        # Routes summary
        if routes is not None:
            if isinstance(routes, (dict, list)):
                self.txt_routes.setPlainText(json.dumps(routes, ensure_ascii=False, indent=2))
            else:
                self.txt_routes.setPlainText(str(routes))

    # ------------------------------------------------------------------
    # User Actions
    # ------------------------------------------------------------------

    def _on_join_text_changed(self) -> None:
        raw = self.input_join.toPlainText().strip()
        if not raw:
            self.lbl_join_preview.setText("粘贴邀请码后将在此处实时解析并显示预览信息。")
            self.lbl_join_preview.setStyleSheet(
                "background-color: #0b1220; border: 1px solid #334155; border-radius: 6px; padding: 8px; color: #cbd5e1;"
            )
            self.lbl_short_code_preview.setVisible(False)
            self.qr_widget.clear_qr()
            self.qr_widget.setVisible(False)
            return
        try:
            parsed = resolve_join_input(raw)
            prev = parsed["preview"]
            src = "短邀请码 (VM1-)" if parsed.get("from_short_code") else "完整链接 (veilmesh://join)"
            self.lbl_join_preview.setText(
                f"解析成功 · {src}\n"
                f"网络名称：{prev['network_name']}\n"
                f"打洞 VPS：{prev['rendezvous_addr']}  |  伪装域名：{prev['disguise_domain']}\n"
                f"零知识密钥：{prev['zero_knowledge_label']}\n"
                f"有效期：{prev['expiry_label']}"
            )
            border = "#dc2626" if prev["is_expired"] else "#16a34a"
            color = "#fca5a5" if prev["is_expired"] else "#bbf7d0"
            self.lbl_join_preview.setStyleSheet(
                f"background-color: #0b1220; border: 1px solid {border}; border-radius: 6px; padding: 8px; color: {color};"
            )
            short_code = raw if parsed.get("from_short_code") else encode_short_invite_code(parsed["uri"])
            self.lbl_short_code_preview.setText(f"短码 (VM1-)：{short_code}")
            self.lbl_short_code_preview.setVisible(True)
            self.qr_widget.setVisible(True)
            self.qr_widget.set_content(short_code)
        except ValueError as exc:
            self.lbl_join_preview.setText(f"格式有误：{exc}")
            self.lbl_join_preview.setStyleSheet(
                "background-color: #0b1220; border: 1px solid #d97706; border-radius: 6px; padding: 8px; color: #fcd34d;"
            )
            self.lbl_short_code_preview.setVisible(False)
            self.qr_widget.clear_qr()
            self.qr_widget.setVisible(False)

    def _on_join_clear(self) -> None:
        self.input_join.clear()
        self.lbl_join_status.setText("")

    def _on_join_submit(self) -> None:
        raw = self.input_join.toPlainText().strip()
        try:
            parsed = resolve_join_input(raw)
        except ValueError as exc:
            self.lbl_join_status.setText(f"本地校验未通过：{exc}")
            self.lbl_join_status.setStyleSheet("color: #fca5a5;")
            return

        self.btn_join_submit.setEnabled(False)
        self.lbl_join_status.setText("正在提交入网请求…")
        self.lbl_join_status.setStyleSheet("color: #7dd3fc;")

        def job() -> None:
            try:
                resp = self.api.post_join(parsed["uri"])
                net_label = resp.get("network_name") or parsed["preview"]["network_name"]
                self._last_network_name = str(net_label)
                self._signals.action_done.emit("join", True, f"已成功加入网络：{net_label}")
            except ApiError as exc:
                self._signals.action_done.emit("join", False, f"入网失败：{exc}")

        self._run_bg(job)

    def _on_exit_selection_changed(self) -> None:
        is_direct = self.combo_exit.currentData() == "direct"
        self.chk_apply_routes.setEnabled(not is_direct)
        if is_direct:
            self.chk_apply_routes.setChecked(False)
        elif not self._exit_user_touched:
            self.chk_apply_routes.setChecked(True)

    def _on_apply_exit(self) -> None:
        selected = self.combo_exit.currentData()
        apply_routes = self.chk_apply_routes.isChecked() and selected != "direct"
        if selected != "direct":
            reply = QMessageBox.question(
                self,
                "确认切换出口",
                f"确定要将上网出口切换为「{self.combo_exit.currentText()}」吗？\n\n"
                + (
                    "将同时接管系统默认路由，全部上网流量走该出口节点。"
                    if apply_routes
                    else "仅记录出口偏好，暂不接管系统默认路由。"
                ),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if reply != QMessageBox.StandardButton.Yes:
                return

        self.btn_apply_exit.setEnabled(False)
        self.lbl_exit_status.setText("正在应用出口设置…")

        def job() -> None:
            try:
                resp = self.api.post_exit(selected, apply_system_routes=apply_routes)
                msg = resp.get("message") or (
                    "已切换出口设置" if selected != "direct" else "已切回仅组网（直连）"
                )
                self._signals.action_done.emit("exit", True, str(msg))
            except ApiError as exc:
                self._signals.action_done.emit("exit", False, f"切换出口失败：{exc}")

        self._run_bg(job)

    @Slot()
    def _switch_to_mesh_only(self) -> None:
        def job() -> None:
            try:
                self.api.post_exit("direct", apply_system_routes=False)
                self._signals.action_done.emit("exit", True, "已切回仅组网（和平共存）")
            except ApiError as exc:
                self._signals.action_done.emit("exit", False, f"切回仅组网失败：{exc}")

        self._run_bg(job)

    @Slot()
    def _open_admin_panel(self) -> None:
        webbrowser.open(f"{self.api.base_url}/#admin")
        self.append_log(f"已在浏览器打开高级管理台：{self.api.base_url}/#admin")

    @Slot()
    def _on_elevate_clicked(self) -> None:
        reply = QMessageBox.question(
            self,
            "提权重启",
            "将以管理员权限重启 VeilMesh 客户端，并先停止当前托管的后台服务。\n\n确定继续吗？",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.Yes,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        self._persist_ui_settings()
        ok, msg = relaunch_as_admin(app_dir=self.daemon.app_dir, daemon_manager=self.daemon)
        self.append_log(msg)
        if ok:
            self._allow_quit = True
            self._poll_timer.stop()
            if self._tray is not None:
                self._tray.hide()
            app = QApplication.instance()
            if app is not None:
                app.quit()
        else:
            QMessageBox.warning(self, "提权重启未完成", msg)

    def _selected_peer(self) -> Optional[Dict[str, Any]]:
        row = self.table_peers.currentRow()
        if 0 <= row < len(self._peers_snapshot):
            return self._peers_snapshot[row]
        if self._peers_snapshot:
            return self._peers_snapshot[0]
        return None

    @Slot()
    def _on_copy_peer_domain(self) -> None:
        peer = self._selected_peer()
        if peer is None:
            self.lbl_peer_action_status.setText("请先在列表中选择一台设备")
            return
        domain = format_peer_vm_local_domain(peer)
        QApplication.clipboard().setText(domain)
        self.lbl_peer_action_status.setText(f"已复制内网域名：{domain}")
        self.lbl_peer_action_status.setStyleSheet("color: #6ee7b7;")
        self.append_log(f"已复制设备域名：{domain}")

    @Slot()
    def _on_ping_selected_peer(self) -> None:
        peer = self._selected_peer()
        if peer is None:
            self.lbl_peer_action_status.setText("请先在列表中选择一台设备")
            return
        ip = str(peer.get("virtual_ipv4") or peer.get("ipv4") or "").strip()
        if not ip or ip == "—":
            self.lbl_peer_action_status.setText("该设备暂无虚拟 IPv4 地址")
            return
        self.btn_ping_peer.setEnabled(False)
        self.lbl_peer_action_status.setText(f"正在 Ping {ip} …")
        self.lbl_peer_action_status.setStyleSheet("color: #7dd3fc;")

        def job() -> None:
            ok, msg = ping_peer_host(ip, count=2, timeout_ms=1500)
            self._signals.action_done.emit("ping", ok, msg)

        self._run_bg(job)

    @Slot()
    def _on_export_diagnostics(self) -> None:
        try:
            saved = export_sanitized_diagnostics(
                self._last_status,
                self._last_routes,
                self._log_entries,
                self.daemon.data_dir,
            )
            msg = f"已导出脱敏诊断包：{saved}"
            self.lbl_diag_path.setText(msg)
            self.lbl_diag_path.setVisible(True)
            self.append_log(msg)
        except OSError as exc:
            msg = f"导出脱敏诊断包失败：{exc}"
            self.lbl_diag_path.setText(msg)
            self.lbl_diag_path.setStyleSheet("color: #fca5a5; font-size: 11px;")
            self.lbl_diag_path.setVisible(True)
            self.append_log(msg)

    @Slot(str, bool, str)
    def _on_action_done(self, action: str, ok: bool, message: str) -> None:
        self.append_log(message)
        if action == "join":
            self.btn_join_submit.setEnabled(True)
            self.lbl_join_status.setText(message)
            self.lbl_join_status.setStyleSheet("color: #6ee7b7;" if ok else "color: #fca5a5;")
            if ok:
                self._persist_ui_settings()
        elif action == "exit":
            self.btn_apply_exit.setEnabled(True)
            self.lbl_exit_status.setText(message)
            if ok:
                self._persist_ui_settings()
        elif action == "ping":
            self.btn_ping_peer.setEnabled(True)
            self.lbl_peer_action_status.setText(message)
            self.lbl_peer_action_status.setStyleSheet("color: #6ee7b7;" if ok else "color: #fca5a5;")
            return
        if ok:
            self._trigger_poll()


def _try_notify_existing_instance(key: str = SINGLE_INSTANCE_KEY) -> bool:
    sock = QLocalSocket()
    sock.connectToServer(key)
    if sock.waitForConnected(250):
        sock.write(b"SHOW\n")
        sock.flush()
        sock.waitForBytesWritten(250)
        sock.disconnectFromServer()
        return True
    return False


def main() -> int:
    app = QApplication(sys.argv)
    app.setQuitOnLastWindowClosed(False)
    app.setApplicationName("VeilMesh")

    if _try_notify_existing_instance(SINGLE_INSTANCE_KEY):
        return 0

    QLocalServer.removeServer(SINGLE_INSTANCE_KEY)
    server = QLocalServer()
    server.listen(SINGLE_INSTANCE_KEY)

    win = VeilMeshMainWindow(auto_start=True, enable_tray=True)

    def on_new_conn() -> None:
        conn = server.nextPendingConnection()
        if conn is not None:
            conn.readyRead.connect(win.bring_to_front)
            conn.disconnected.connect(conn.deleteLater)
        win.bring_to_front()

    server.newConnection.connect(on_new_conn)
    win.show()
    exit_code = app.exec()
    server.close()
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
