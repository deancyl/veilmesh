# -*- coding: utf-8 -*-
"""Tests for VeilMesh native Windows Qt client."""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

APP_DIR = Path(__file__).resolve().parent.parent
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

from client_api import (
    DaemonManager,
    crc16_ccitt,
    decode_short_invite_code,
    encode_short_invite_code,
    format_path_verdict,
    resolve_join_input,
)

SAMPLE_NET = "11" * 32
SAMPLE_RK = "22" * 32
SAMPLE_SID = "aabbccddeeff0011"
SAMPLE_SIG = "33" * 64
SAMPLE_SPK = "44" * 32
SAMPLE_NK = "55" * 32
SAMPLE_EXP = 1893456000
SAMPLE_URI = (
    f"veilmesh://join?net={SAMPLE_NET}&rk={SAMPLE_RK}&rdv=vps.example.com%3A443"
    f"&sid={SAMPLE_SID}&exp={SAMPLE_EXP}&name=HomeMesh&spk={SAMPLE_SPK}"
    f"&sni=cdn.example.com&nk={SAMPLE_NK}&sig={SAMPLE_SIG}"
)


class InviteCodecTests(unittest.TestCase):
    def test_crc16_ccitt_false_standard_vector(self) -> None:
        # Standard CRC-16/CCITT-FALSE check value for "123456789" is 0x29B1.
        self.assertEqual(crc16_ccitt(b"123456789"), 0x29B1)

    def test_short_code_round_trip(self) -> None:
        code = encode_short_invite_code(SAMPLE_URI)
        self.assertTrue(code.startswith("VM1-"))
        decoded = decode_short_invite_code(code)
        self.assertEqual(decoded, SAMPLE_URI)

        resolved = resolve_join_input(code, now_sec=1700000000)
        self.assertTrue(resolved["from_short_code"])
        self.assertEqual(resolved["network_id"], SAMPLE_NET)
        self.assertEqual(resolved["network_name"], "HomeMesh")
        self.assertEqual(resolved["sni"], "cdn.example.com")
        self.assertEqual(resolved["network_key"], SAMPLE_NK)
        self.assertFalse(resolved["preview"]["is_expired"])
        self.assertIn("HomeMesh", resolved["preview"]["summary_text"])

    def test_short_code_tamper_rejected(self) -> None:
        code = encode_short_invite_code(SAMPLE_URI)
        # Flip one CRC hex digit
        last = code[-1]
        tampered_crc = code[:-1] + ("0" if last != "0" else "1")
        with self.assertRaises(ValueError) as ctx:
            decode_short_invite_code(tampered_crc)
        self.assertIn("校验失败", str(ctx.exception))

        # Corrupt one character inside base64 payload
        mid = len(code) // 2
        ch = code[mid]
        repl = "A" if ch != "A" else "B"
        tampered_body = code[:mid] + repl + code[mid + 1 :]
        with self.assertRaises(ValueError):
            decode_short_invite_code(tampered_body)

    def test_js_interop_vector_when_node_available(self) -> None:
        node = shutil.which("node")
        qr_mjs = APP_DIR.parent / "panel-web" / "qrcode.mjs"
        if not node or not qr_mjs.is_file():
            self.skipTest("node or apps/panel-web/qrcode.mjs not available")
        script = (
            f"import {{ encodeShortInviteCode, decodeShortInviteCode }} from {qr_mjs.as_uri()!r};"
            f"console.log(encodeShortInviteCode({SAMPLE_URI!r}));"
        )
        proc = subprocess.run(
            [node, "--input-type=module", "-e", script],
            capture_output=True,
            timeout=10,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", errors="replace"))
        js_code = proc.stdout.decode("utf-8").strip()
        self.assertEqual(decode_short_invite_code(js_code), SAMPLE_URI)
        self.assertEqual(encode_short_invite_code(SAMPLE_URI), js_code)

    def test_resolve_full_uri(self) -> None:
        resolved = resolve_join_input(SAMPLE_URI, now_sec=SAMPLE_EXP + 10)
        self.assertFalse(resolved["from_short_code"])
        self.assertTrue(resolved["preview"]["is_expired"])


class PathVerdictTests(unittest.TestCase):
    def test_empty_status(self) -> None:
        diag = format_path_verdict({})
        self.assertEqual(diag["verdict_variant"], "neutral")
        self.assertEqual(diag["coexistence_mode"], "clean")
        self.assertFalse(diag["competing_tun_detected"])
        pill_ids = {p["id"] for p in diag["pills"]}
        self.assertEqual(pill_ids, {"obf_udp", "pq_kem", "action_tree", "udp_hop", "peer_relay"})

    def test_lan_and_exit_conflict(self) -> None:
        diag = format_path_verdict(
            {
                "rtt_ms": 12,
                "path_tier": "LanPhysical",
                "obf_mode": "v3-xor",
                "pq_kem": "hybrid",
                "obf_genome": {"generation": 7, "action_tree": ["pad", "jitter"]},
                "udp_hop": {"enabled": True, "current_port": 51820, "interval_sec": 30},
                "competing_tun_detected": True,
                "competing_tun_routes": ["198.18.0.0/15 via 198.18.0.1"],
                "exit_routes_active": True,
            }
        )
        self.assertEqual(diag["verdict_variant"], "ok")
        self.assertIn("局域网直连", diag["verdict"])
        self.assertEqual(diag["coexistence_mode"], "exit_conflict")
        self.assertTrue(diag["competing_tun_detected"])
        labels = " ".join(p["label"] for p in diag["pills"])
        self.assertIn("ObfUDP v3", labels)
        self.assertIn("ML-KEM-768", labels)
        self.assertIn("ActionTree · Gen 7", labels)
        self.assertIn("udphop", labels)
        self.assertIn("Peer Relay", labels)

    def test_relay_verdict_and_mesh_coexist(self) -> None:
        diag = format_path_verdict(
            {
                "rtt_ms": 88,
                "relay_hops": 1,
                "competing_tun_detected": True,
                "exit_routes_active": False,
            }
        )
        self.assertEqual(diag["verdict_variant"], "warn")
        self.assertIn("1 跳", diag["verdict"])
        self.assertEqual(diag["coexistence_mode"], "mesh_coexist_ok")


class DaemonManagerTests(unittest.TestCase):
    def test_find_daemon_exe_priority(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app_dir = root / "desktop-win"
            lad = root / "localappdata"
            app_dir.mkdir(parents=True)
            rt_dir = lad / "veilmesh-runtime"
            tgt_dir = lad / "veilmesh-target" / "release"
            rt_dir.mkdir(parents=True)
            tgt_dir.mkdir(parents=True)

            mgr = DaemonManager(app_dir=app_dir, data_dir=app_dir / "data", local_app_data=str(lad))
            self.assertIsNone(mgr.find_daemon_exe())

            # Third priority: target/release
            tgt_exe = tgt_dir / "veilmesh-daemon.exe"
            tgt_exe.write_bytes(b"mz")
            self.assertEqual(mgr.find_daemon_exe(), tgt_exe.resolve())

            # Second priority: veilmesh-runtime
            rt_exe = rt_dir / "veilmesh-daemon.exe"
            rt_exe.write_bytes(b"mz")
            self.assertEqual(mgr.find_daemon_exe(), rt_exe.resolve())

            # First priority: app_dir
            app_exe = app_dir / "veilmesh-daemon.exe"
            app_exe.write_bytes(b"mz")
            self.assertEqual(mgr.find_daemon_exe(), app_exe.resolve())


class QtWindowTests(unittest.TestCase):
    def test_main_window_offscreen(self) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PySide6.QtWidgets import QApplication
        from veilmesh_qt import VeilMeshMainWindow

        app = QApplication.instance() or QApplication([])
        self.assertIsNotNone(app)

        win = VeilMeshMainWindow(auto_start=False, enable_tray=False)
        try:
            self.assertEqual(win.tabs.count(), 3)
            self.assertEqual(win.btn_quit.text(), "彻底退出")
            win.apply_status(
                {
                    "virtual_ipv4": "10.196.0.12",
                    "virtual_ipv6": "fd01::c",
                    "rtt_ms": 18,
                    "tx_bytes": 2048,
                    "rx_bytes": 4096,
                    "path_tier": "DirectPublicIpv4",
                    "competing_tun_detected": True,
                    "exit_routes_active": True,
                    "competing_tun_routes": ["198.18.0.0/15"],
                    "peers": [
                        {
                            "node_id": "aa" * 32,
                            "name": "openwrt-home",
                            "ipv4": "10.196.0.1",
                            "roles": ["exit_node"],
                            "rtt_ms": 18,
                            "online": True,
                        }
                    ],
                },
                routes=[{"dst": "10.196.0.0/16", "via": "vm0"}],
            )
            self.assertEqual(win.lbl_ipv4.text(), "10.196.0.12")
            self.assertEqual(win.table_peers.rowCount(), 1)
            self.assertFalse(win.coexist_frame.isHidden())

            # Test live join preview with VM1 short code
            code = encode_short_invite_code(SAMPLE_URI)
            win.input_join.setPlainText(code)
            self.assertIn("HomeMesh", win.lbl_join_preview.text())

            # Incremental log append
            win.append_log("测试日志行 1")
            self.assertIn("测试日志行 1", win.txt_logs.toPlainText())
        finally:
            win.close()


if __name__ == "__main__":
    unittest.main()
