# -*- coding: utf-8 -*-
"""Visual Topology Canvas & Live Metrics Sparkline widgets for VeilMesh Qt client.

Pure PySide6 QPainter rendering — zero third-party plotting dependencies.
"""

from __future__ import annotations

from collections import deque
import math
import time
from typing import Any, Deque, Dict, List, Optional, Tuple

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QFont, QPainter, QPainterPath, QPen
from PySide6.QtWidgets import QWidget

EDGE_DIRECT_COLOR = QColor("#22c55e")     # green solid: 局域网直连/公网直连
EDGE_RELAY_COLOR = QColor("#f59e0b")      # amber dashed: 国内 Peer 中继
EDGE_RDV_COLOR = QColor("#64748b")        # slate dashed: 境外打洞服 · 仅协助打洞·不过数据

NODE_LOCAL_BG = QColor("#0284c7")
NODE_LOCAL_BORDER = QColor("#7dd3fc")
NODE_PEER_ONLINE_BG = QColor("#064e3b")
NODE_PEER_ONLINE_BORDER = QColor("#34d399")
NODE_PEER_RELAY_BG = QColor("#451a03")
NODE_PEER_RELAY_BORDER = QColor("#fbbf24")
NODE_PEER_OFFLINE_BG = QColor("#1e293b")
NODE_PEER_OFFLINE_BORDER = QColor("#475569")
NODE_RDV_BG = QColor("#0f172a")
NODE_RDV_BORDER = QColor("#64748b")


def _classify_peer_edge(peer: Dict[str, Any], primary_tier: Optional[str]) -> str:
    """Return 'direct', 'relay', or 'offline' for a peer."""
    if not peer.get("online", False):
        return "offline"
    relay_hops = peer.get("relay_hops")
    if relay_hops is None:
        relay_hops = peer.get("hops")
    if isinstance(relay_hops, (int, float)) and not isinstance(relay_hops, bool) and relay_hops > 0:
        return "relay"
    tier = str(peer.get("path_tier") or primary_tier or "").strip().lower()
    if tier in ("relay", "domestic_relay", "peer_relay", "peerrelay"):
        return "relay"
    return "direct"


class TopologyCanvas(QWidget):
    """Radial QPainter mesh topology view centered on the local node."""

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.setMinimumSize(420, 290)
        self._status: Dict[str, Any] = {}

    def update_topology(self, status: Optional[Dict[str, Any]]) -> None:
        self._status = status if isinstance(status, dict) else {}
        self.update()

    def paintEvent(self, event: Any) -> None:  # noqa: ARG002
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)

        w = float(self.width())
        h = float(self.height())

        # Background card
        painter.setPen(QPen(QColor("#334155"), 1.0))
        painter.setBrush(QColor("#0b1220"))
        painter.drawRoundedRect(QRectF(1, 1, w - 2, h - 2), 8, 8)

        # Title
        title_font = QFont("Microsoft YaHei UI", 10, QFont.Weight.DemiBold)
        painter.setFont(title_font)
        painter.setPen(QColor("#e2e8f0"))
        painter.drawText(QRectF(14, 10, w - 28, 22), Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter, "实时组网拓扑")

        # Center coordinate for local node
        cx = w * 0.5
        cy = h * 0.50

        status = self._status
        local_name = str(status.get("node_name") or status.get("hostname") or "本机")
        local_ip = str(status.get("virtual_ipv4") or status.get("ipv4") or "—")

        endpoints = status.get("active_peer_endpoints") if isinstance(status.get("active_peer_endpoints"), list) else []
        primary_ep = endpoints[0] if endpoints and isinstance(endpoints[0], dict) else None
        primary_tier = primary_ep.get("path_tier") if primary_ep else status.get("path_tier")

        peers_raw = status.get("peers") if isinstance(status.get("peers"), list) else []
        peers: List[Dict[str, Any]] = [p for p in peers_raw if isinstance(p, dict)]

        rdv_addr = status.get("rendezvous_addr") or status.get("rendezvous") or ""
        rdv_connected = status.get("rendezvous_connected")
        show_rdv = bool(rdv_addr) or rdv_connected is not None

        nodes_to_draw: List[Tuple[str, Dict[str, Any]]] = [("peer", p) for p in peers]
        if show_rdv:
            nodes_to_draw.append(
                (
                    "rdv",
                    {
                        "name": "境外打洞服",
                        "subtitle": "仅协助打洞·不过数据",
                        "ip": str(rdv_addr) if rdv_addr else ("已连接" if rdv_connected else "待连接"),
                        "online": bool(rdv_connected),
                    },
                )
            )

        radius_x = max(90.0, min(w * 0.36, 260.0))
        radius_y = max(72.0, min(h * 0.32, 135.0))

        # Compute radial positions
        positions: List[Tuple[str, Dict[str, Any], QPointF]] = []
        count = len(nodes_to_draw)
        if count == 0:
            small_font = QFont("Microsoft YaHei UI", 9)
            painter.setFont(small_font)
            painter.setPen(QColor("#64748b"))
            painter.drawText(
                QRectF(16, cy + 44, w - 32, 24),
                Qt.AlignmentFlag.AlignCenter,
                "尚未发现对端设备（入网后将自动展示拓扑连线）",
            )
        else:
            start_angle = -math.pi / 2.0
            for idx, (kind, info) in enumerate(nodes_to_draw):
                angle = start_angle + (2.0 * math.pi * idx) / count
                nx = cx + math.cos(angle) * radius_x
                ny = cy + math.sin(angle) * radius_y
                positions.append((kind, info, QPointF(nx, ny)))

        # Draw edges first
        label_font = QFont("Microsoft YaHei UI", 8)
        painter.setFont(label_font)
        center_pt = QPointF(cx, cy)

        for kind, info, pt in positions:
            if kind == "rdv":
                pen = QPen(EDGE_RDV_COLOR, 1.8, Qt.PenStyle.DashLine)
                painter.setPen(pen)
                painter.drawLine(center_pt, pt)
                mid = QPointF((cx + pt.x()) * 0.5, (cy + pt.y()) * 0.5)
                self._draw_pill_label(painter, mid, "仅协助打洞·不过数据", EDGE_RDV_COLOR, QColor("#0f172a"))
            else:
                edge_kind = _classify_peer_edge(info, primary_tier)
                if edge_kind == "direct":
                    pen = QPen(EDGE_DIRECT_COLOR, 2.4, Qt.PenStyle.SolidLine)
                    badge_text = "直连"
                    badge_color = EDGE_DIRECT_COLOR
                elif edge_kind == "relay":
                    pen = QPen(EDGE_RELAY_COLOR, 2.2, Qt.PenStyle.DashLine)
                    badge_text = "国内 Peer 中继"
                    badge_color = EDGE_RELAY_COLOR
                else:
                    pen = QPen(QColor("#334155"), 1.2, Qt.PenStyle.DotLine)
                    badge_text = "离线"
                    badge_color = QColor("#64748b")
                painter.setPen(pen)
                painter.drawLine(center_pt, pt)

                rtt = info.get("rtt_ms")
                if isinstance(rtt, (int, float)) and not isinstance(rtt, bool) and edge_kind != "offline":
                    badge_text = f"{round(rtt)} ms"
                mid = QPointF((cx + pt.x()) * 0.5, (cy + pt.y()) * 0.5)
                self._draw_pill_label(painter, mid, badge_text, badge_color, QColor("#0f172a"))

        # Draw peer / rdv nodes
        for kind, info, pt in positions:
            if kind == "rdv":
                self._draw_node_box(
                    painter,
                    pt,
                    w=138,
                    h=52,
                    bg=NODE_RDV_BG,
                    border=NODE_RDV_BORDER,
                    title=str(info.get("name") or "境外打洞服"),
                    subtitle=str(info.get("ip") or "—"),
                    title_color=QColor("#cbd5e1"),
                )
            else:
                edge_kind = _classify_peer_edge(info, primary_tier)
                if edge_kind == "direct":
                    bg, border = NODE_PEER_ONLINE_BG, NODE_PEER_ONLINE_BORDER
                elif edge_kind == "relay":
                    bg, border = NODE_PEER_RELAY_BG, NODE_PEER_RELAY_BORDER
                else:
                    bg, border = NODE_PEER_OFFLINE_BG, NODE_PEER_OFFLINE_BORDER
                nid = str(info.get("node_id") or "")
                name = str(info.get("name") or (nid[:8] if nid else "Peer"))
                pv4 = str(info.get("virtual_ipv4") or info.get("ipv4") or "—")
                rtt = info.get("rtt_ms")
                sub = pv4
                if isinstance(rtt, (int, float)) and not isinstance(rtt, bool) and info.get("online"):
                    sub = f"{pv4} · {round(rtt)}ms"
                self._draw_node_box(
                    painter,
                    pt,
                    w=138,
                    h=50,
                    bg=bg,
                    border=border,
                    title=name,
                    subtitle=sub,
                    title_color=QColor("#f8fafc"),
                )

        # Draw local center node on top
        self._draw_node_box(
            painter,
            center_pt,
            w=132,
            h=54,
            bg=NODE_LOCAL_BG,
            border=NODE_LOCAL_BORDER,
            title=local_name,
            subtitle=local_ip,
            title_color=QColor("#ffffff"),
        )

        # Bottom legend
        self._draw_legend(painter, w, h)
        painter.end()

    def _draw_node_box(
        self,
        painter: QPainter,
        center: QPointF,
        w: float,
        h: float,
        bg: QColor,
        border: QColor,
        title: str,
        subtitle: str,
        title_color: QColor,
    ) -> None:
        rect = QRectF(center.x() - w / 2.0, center.y() - h / 2.0, w, h)
        painter.setPen(QPen(border, 1.8))
        painter.setBrush(bg)
        painter.drawRoundedRect(rect, 10, 10)

        t_font = QFont("Microsoft YaHei UI", 9, QFont.Weight.Bold)
        painter.setFont(t_font)
        painter.setPen(title_color)
        disp_title = title if len(title) <= 16 else title[:15] + "…"
        painter.drawText(
            QRectF(rect.left() + 6, rect.top() + 5, rect.width() - 12, 20),
            Qt.AlignmentFlag.AlignCenter,
            disp_title,
        )

        s_font = QFont("Consolas", 8)
        painter.setFont(s_font)
        painter.setPen(QColor("#cbd5e1"))
        disp_sub = subtitle if len(subtitle) <= 22 else subtitle[:21] + "…"
        painter.drawText(
            QRectF(rect.left() + 4, rect.top() + 26, rect.width() - 8, 18),
            Qt.AlignmentFlag.AlignCenter,
            disp_sub,
        )

    def _draw_pill_label(
        self,
        painter: QPainter,
        center: QPointF,
        text: str,
        border_color: QColor,
        bg_color: QColor,
    ) -> None:
        fm = painter.fontMetrics()
        tw = fm.horizontalAdvance(text)
        pw = tw + 12.0
        ph = 18.0
        rect = QRectF(center.x() - pw / 2.0, center.y() - ph / 2.0, pw, ph)
        painter.setPen(QPen(border_color, 1.0))
        painter.setBrush(bg_color)
        painter.drawRoundedRect(rect, 6, 6)
        painter.setPen(border_color)
        painter.drawText(rect, Qt.AlignmentFlag.AlignCenter, text)

    def _draw_legend(self, painter: QPainter, w: float, h: float) -> None:
        items = [
            (EDGE_DIRECT_COLOR, Qt.PenStyle.SolidLine, "局域网/公网直连"),
            (EDGE_RELAY_COLOR, Qt.PenStyle.DashLine, "国内 Peer 中继"),
            (EDGE_RDV_COLOR, Qt.PenStyle.DashLine, "境外打洞服 · 仅协助打洞·不过数据"),
        ]
        font = QFont("Microsoft YaHei UI", 8)
        painter.setFont(font)
        fm = painter.fontMetrics()
        y = h - 18.0
        x = 16.0
        for color, style, label in items:
            if x > w - 120:
                break
            painter.setPen(QPen(color, 2.2, style))
            painter.drawLine(QPointF(x, y), QPointF(x + 22, y))
            x += 27
            painter.setPen(QColor("#94a3b8"))
            tw = fm.horizontalAdvance(label)
            painter.drawText(QRectF(x, y - 9, tw + 4, 18), Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter, label)
            x += tw + 18


class MetricsSparklineWidget(QWidget):
    """Dual rolling 60-sample QPainter sparkline (RTT ms + TX/RX KiB/s)."""

    MAX_SAMPLES = 60

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.setMinimumSize(420, 175)
        self._rtt_samples: Deque[Optional[float]] = deque(maxlen=self.MAX_SAMPLES)
        self._tx_kibs: Deque[float] = deque(maxlen=self.MAX_SAMPLES)
        self._rx_kibs: Deque[float] = deque(maxlen=self.MAX_SAMPLES)
        self._prev_tx: Optional[float] = None
        self._prev_rx: Optional[float] = None
        self._prev_ts: Optional[float] = None

    @property
    def sample_count(self) -> int:
        return len(self._rtt_samples)

    def push_sample(
        self,
        rtt_ms: Optional[float],
        tx_bytes: Optional[float],
        rx_bytes: Optional[float],
        timestamp: Optional[float] = None,
    ) -> None:
        now = float(timestamp) if timestamp is not None else time.monotonic()

        tx_val = float(tx_bytes) if isinstance(tx_bytes, (int, float)) and not isinstance(tx_bytes, bool) else None
        rx_val = float(rx_bytes) if isinstance(rx_bytes, (int, float)) and not isinstance(rx_bytes, bool) else None

        tx_rate = 0.0
        rx_rate = 0.0
        if self._prev_ts is not None:
            dt = now - self._prev_ts
            if dt > 0.05:
                if tx_val is not None and self._prev_tx is not None and tx_val >= self._prev_tx:
                    tx_rate = (tx_val - self._prev_tx) / 1024.0 / dt
                if rx_val is not None and self._prev_rx is not None and rx_val >= self._prev_rx:
                    rx_rate = (rx_val - self._prev_rx) / 1024.0 / dt

        if tx_val is not None:
            self._prev_tx = tx_val
        if rx_val is not None:
            self._prev_rx = rx_val
        self._prev_ts = now

        clean_rtt = (
            float(rtt_ms)
            if isinstance(rtt_ms, (int, float)) and not isinstance(rtt_ms, bool) and rtt_ms >= 0
            else None
        )
        self._rtt_samples.append(clean_rtt)
        self._tx_kibs.append(tx_rate)
        self._rx_kibs.append(rx_rate)
        self.update()

    def paintEvent(self, event: Any) -> None:  # noqa: ARG002
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)

        w = float(self.width())
        h = float(self.height())
        painter.setPen(QPen(QColor("#334155"), 1.0))
        painter.setBrush(QColor("#0b1220"))
        painter.drawRoundedRect(QRectF(1, 1, w - 2, h - 2), 8, 8)

        gap = 14.0
        chart_w = (w - 28.0 - gap) / 2.0
        chart_h = h - 42.0
        top_y = 30.0

        # Left chart: RTT ms
        rtt_vals = [v for v in self._rtt_samples if v is not None]
        latest_rtt = f"{rtt_vals[-1]:.0f} ms" if rtt_vals else "—"
        self._draw_chart_box(
            painter,
            QRectF(14.0, top_y, chart_w, chart_h),
            title=f"延迟 RTT（当前 {latest_rtt}）",
            series=[(list(self._rtt_samples), QColor("#38bdf8"), "RTT")],
            unit="ms",
            min_max=20.0,
        )

        # Right chart: TX/RX KiB/s
        latest_tx = self._tx_kibs[-1] if self._tx_kibs else 0.0
        latest_rx = self._rx_kibs[-1] if self._rx_kibs else 0.0
        self._draw_chart_box(
            painter,
            QRectF(14.0 + chart_w + gap, top_y, chart_w, chart_h),
            title=f"吞吐 TX {latest_tx:.1f} / RX {latest_rx:.1f} KiB/s",
            series=[
                (list(self._tx_kibs), QColor("#fbbf24"), "TX"),
                (list(self._rx_kibs), QColor("#34d399"), "RX"),
            ],
            unit="KiB/s",
            min_max=10.0,
        )

        # Header
        h_font = QFont("Microsoft YaHei UI", 10, QFont.Weight.DemiBold)
        painter.setFont(h_font)
        painter.setPen(QColor("#e2e8f0"))
        painter.drawText(
            QRectF(14, 7, w - 28, 20),
            Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter,
            f"实时性能曲线（最近 {len(self._rtt_samples)}/{self.MAX_SAMPLES} 采样）",
        )
        painter.end()

    def _draw_chart_box(
        self,
        painter: QPainter,
        rect: QRectF,
        title: str,
        series: List[Tuple[List[Optional[float]], QColor, str]],
        unit: str,
        min_max: float,
    ) -> None:
        painter.setPen(QPen(QColor("#1e293b"), 1.0))
        painter.setBrush(QColor("#0f172a"))
        painter.drawRoundedRect(rect, 6, 6)

        t_font = QFont("Microsoft YaHei UI", 8, QFont.Weight.DemiBold)
        painter.setFont(t_font)
        painter.setPen(QColor("#cbd5e1"))
        painter.drawText(
            QRectF(rect.left() + 8, rect.top() + 4, rect.width() - 16, 16),
            Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter,
            title,
        )

        plot_left = rect.left() + 8.0
        plot_right = rect.right() - 8.0
        plot_top = rect.top() + 24.0
        plot_bottom = rect.bottom() - 10.0
        plot_w = max(10.0, plot_right - plot_left)
        plot_h = max(10.0, plot_bottom - plot_top)

        # Subtle horizontal grid lines
        painter.setPen(QPen(QColor("#1e293b"), 1.0, Qt.PenStyle.DotLine))
        for frac in (0.0, 0.5, 1.0):
            gy = plot_top + plot_h * frac
            painter.drawLine(QPointF(plot_left, gy), QPointF(plot_right, gy))

        # Compute max value across all series
        peak = min_max
        for vals, _, _ in series:
            for v in vals:
                if v is not None and v > peak:
                    peak = v
        peak *= 1.15

        # Max label
        m_font = QFont("Consolas", 7)
        painter.setFont(m_font)
        painter.setPen(QColor("#64748b"))
        painter.drawText(
            QRectF(plot_right - 72, rect.top() + 4, 64, 16),
            Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter,
            f"max {peak:.0f} {unit}",
        )

        for vals, color, _ in series:
            if len(vals) < 2:
                continue
            path = QPainterPath()
            started = False
            denom = float(self.MAX_SAMPLES - 1)
            start_offset = self.MAX_SAMPLES - len(vals)
            for idx, v in enumerate(vals):
                if v is None:
                    started = False
                    continue
                x = plot_left + ((start_offset + idx) / denom) * plot_w
                y = plot_bottom - (max(0.0, min(v, peak)) / peak) * plot_h
                if not started:
                    path.moveTo(x, y)
                    started = True
                else:
                    path.lineTo(x, y)
            painter.setPen(QPen(color, 1.8))
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.drawPath(path)
