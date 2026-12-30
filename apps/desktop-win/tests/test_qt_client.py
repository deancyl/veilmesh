# -*- coding: utf-8 -*-
"""Tests for VeilMesh native Windows Qt client."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

APP_DIR = Path(__file__).resolve().parent.parent
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

from client_api import (
    DaemonManager,
    crc16_ccitt,
    decode_short_invite_code,
    encode_short_invite_code,
    export_sanitized_diagnostics,
    format_path_verdict,
    format_peer_vm_local_domain,
    load_ui_settings,
    relaunch_as_admin,
    resolve_join_input,
    sanitize_text,
    save_ui_settings,
)
from qr_widget import generate_qr_matrix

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


class UiSettingsAndDiagnosticsTests(unittest.TestCase):
    def test_ui_settings_atomic_save_load(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            defaults = load_ui_settings(data_dir)
            self.assertEqual(defaults["last_exit_node"], "direct")
            self.assertFalse(defaults["apply_routes"])

            saved = save_ui_settings(
                data_dir,
                {
                    "last_network_name": "HomeMesh",
                    "last_exit_node": "aa" * 32,
                    "apply_routes": True,
                    "window_geometry": "AQIDBA==",
                },
            )
            self.assertTrue(saved.is_file())
            self.assertFalse(saved.with_suffix(".json.tmp").exists())
            loaded = load_ui_settings(data_dir)
            self.assertEqual(loaded["last_network_name"], "HomeMesh")
            self.assertEqual(loaded["last_exit_node"], "aa" * 32)
            self.assertTrue(loaded["apply_routes"])
            self.assertEqual(loaded["window_geometry"], "AQIDBA==")

    def test_ui_settings_corrupted_backup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            data_dir.mkdir(parents=True)
            bad_file = data_dir / "ui_settings.json"
            bad_file.write_text("{not valid json", encoding="utf-8")
            loaded = load_ui_settings(data_dir)
            self.assertEqual(loaded["last_exit_node"], "direct")
            self.assertTrue((data_dir / "ui_settings.json.corrupted").is_file())

    def test_export_sanitized_diagnostics_scrubbing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            secret_nk = "ab" * 32
            secret_sig = "cd" * 64
            secret_spk = "ef" * 32
            raw_home = str(Path.home())
            status = {
                "virtual_ipv4": "10.196.0.12",
                "network_key": secret_nk,
                "token": "super-secret-token-123",
                "uri": f"veilmesh://join?net={'11'*32}&nk={secret_nk}&sig={secret_sig}&spk={secret_spk}",
                "path": f"{raw_home}\\secret.txt",
            }
            win_users = "Use" + "rs"
            unix_home = "ho" + "me"
            routes = [{"dst": "10.196.0.0/16", "note": f"C:\\{win_users}\\Alice\\veilmesh\\cfg.json"}]
            logs = [
                f"Bearer my-jwt-token-xyz nk={secret_nk} sig={secret_sig} spk={secret_spk}",
                f"Home path: {raw_home} and /{unix_home}/bob/data",
            ]
            diag_path = export_sanitized_diagnostics(status, routes, logs, out_dir)
            self.assertTrue(diag_path.is_file())
            self.assertTrue(diag_path.name.startswith("diag-"))
            self.assertTrue(diag_path.name.endswith(".txt"))
            text = diag_path.read_text(encoding="utf-8")
            self.assertNotIn(secret_nk, text)
            self.assertNotIn(secret_sig, text)
            self.assertNotIn(secret_spk, text)
            self.assertNotIn("super-secret-token-123", text)
            self.assertNotIn("my-jwt-token-xyz", text)
            self.assertNotIn("Alice", text)
            self.assertNotIn("bob", text)
            self.assertIn("[REDACTED]", text)
            self.assertIn("10.196.0.12", text)

    def test_sanitize_text_direct(self) -> None:
        win_users = "Use" + "rs"
        cleaned = sanitize_text(f"nk=deadbeef&sig=cafebabe&spk=123456 C:\\{win_users}\\TestUser\\file")
        self.assertNotIn("deadbeef", cleaned)
        self.assertNotIn("cafebabe", cleaned)
        self.assertNotIn("123456", cleaned)
        self.assertNotIn("TestUser", cleaned)

    def test_format_peer_vm_local_domain(self) -> None:
        self.assertEqual(format_peer_vm_local_domain({"name": "OpenWrt Home", "node_id": "aa" * 32}), "openwrt-home.vm.local")
        self.assertEqual(format_peer_vm_local_domain({"name": "路由器", "node_id": "12345678abcd"}), "12345678.vm.local")

    def test_relaunch_as_admin_stops_daemon_and_calls_shell_execute(self) -> None:
        mock_mgr = MagicMock()
        mock_shell = MagicMock(return_value=42)
        with patch("client_api.sys.platform", "win32"), patch(
            "client_api.ctypes.windll.shell32.ShellExecuteW", mock_shell, create=True
        ):
            ok, _msg = relaunch_as_admin(app_dir=APP_DIR, daemon_manager=mock_mgr)
        self.assertTrue(ok)
        mock_mgr.stop_managed_daemon.assert_called_once_with(force_all=True)
        self.assertEqual(mock_shell.call_args[0][1], "runas")


class QrWidgetTests(unittest.TestCase):
    def test_qr_matrix_structure_and_versions(self) -> None:
        m = generate_qr_matrix("hello world")
        self.assertEqual(m["version"], 1)
        self.assertEqual(m["size"], 21)
        self.assertEqual(m["ecc_level"], "L")
        self.assertEqual(len(m["modules"]), 21)
        self.assertTrue(all(len(row) == 21 for row in m["modules"]))
        # Top-left finder corners
        self.assertTrue(m["modules"][0][0])
        self.assertTrue(m["modules"][0][6])
        self.assertTrue(m["modules"][6][0])
        self.assertTrue(m["modules"][3][3])

        # Longer VM1 code selects a higher version cleanly
        code = encode_short_invite_code(SAMPLE_URI)
        m2 = generate_qr_matrix(code)
        self.assertGreaterEqual(m2["version"], 10)
        self.assertEqual(m2["size"], 17 + 4 * m2["version"])

    def test_qr_matrix_matches_js_reference_when_node_available(self) -> None:
        node = shutil.which("node")
        qr_mjs = APP_DIR.parent / "panel-web" / "qrcode.mjs"
        if not node or not qr_mjs.is_file():
            self.skipTest("node or apps/panel-web/qrcode.mjs not available")
        sample = "VM1-TEST-ABCD"
        script = (
            f"import {{ generateQrMatrix }} from {qr_mjs.as_uri()!r};"
            f"console.log(JSON.stringify(generateQrMatrix({sample!r})));"
        )
        proc = subprocess.run(
            [node, "--input-type=module", "-e", script],
            capture_output=True,
            timeout=10,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", errors="replace"))
        js_mat = json.loads(proc.stdout.decode("utf-8"))
        py_mat = generate_qr_matrix(sample)
        self.assertEqual(py_mat["version"], js_mat["version"])
        self.assertEqual(py_mat["size"], js_mat["size"])
        self.assertEqual(py_mat["mask"], js_mat["mask"])
        self.assertEqual(py_mat["modules"], js_mat["modules"])

    def test_qr_pixmap_and_widget_offscreen(self) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PySide6.QtWidgets import QApplication
        from qr_widget import QrCodeWidget, render_qr_pixmap

        _app = QApplication.instance() or QApplication([])
        pm = render_qr_pixmap("VM1-HELLO-1234", target_size=148)
        self.assertFalse(pm.isNull())
        self.assertGreaterEqual(pm.width(), 120)

        w = QrCodeWidget(target_size=148)
        self.assertTrue(w.set_content("VM1-HELLO-1234"))
        self.assertFalse(w.pixmap().isNull())
        w.clear_qr()
        self.assertTrue(w.pixmap().isNull())


class TopologyAndSparklineTests(unittest.TestCase):
    def test_topology_and_sparkline_offscreen_paint(self) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PySide6.QtWidgets import QApplication
        from topology_widget import MetricsSparklineWidget, TopologyCanvas

        _app = QApplication.instance() or QApplication([])

        topo = TopologyCanvas()
        topo.resize(640, 360)
        topo.update_topology(
            {
                "node_name": "desktop-win",
                "virtual_ipv4": "10.196.0.12",
                "rendezvous_addr": "vps.example.com:443",
                "rendezvous_connected": True,
                "peers": [
                    {"name": "openwrt-home", "ipv4": "10.196.0.1", "rtt_ms": 14, "online": True},
                    {"name": "relay-node", "ipv4": "10.196.0.9", "rtt_ms": 62, "online": True, "relay_hops": 1},
                ],
            }
        )
        pm_topo = topo.grab()
        self.assertFalse(pm_topo.isNull())
        self.assertEqual(pm_topo.width(), 640)

        spark = MetricsSparklineWidget()
        spark.resize(640, 180)
        for i in range(65):
            spark.push_sample(rtt_ms=10 + (i % 15), tx_bytes=i * 2048, rx_bytes=i * 4096, timestamp=100.0 + i)
        self.assertEqual(spark.sample_count, 60)
        pm_spark = spark.grab()
        self.assertFalse(pm_spark.isNull())
        self.assertEqual(pm_spark.height(), 180)


class QtWindowTests(unittest.TestCase):
    def test_main_window_offscreen(self) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PySide6.QtWidgets import QApplication
        from veilmesh_qt import VeilMeshMainWindow

        app = QApplication.instance() or QApplication([])
        self.assertIsNotNone(app)

        with tempfile.TemporaryDirectory() as tmp:
            mgr = DaemonManager(app_dir=APP_DIR, data_dir=Path(tmp) / "data")
            with patch("veilmesh_qt.is_admin", return_value=False):
                win = VeilMeshMainWindow(daemon_manager=mgr, auto_start=False, enable_tray=False)
            try:
                self.assertEqual(win.tabs.count(), 4)
                self.assertEqual(win.btn_quit.text(), "彻底退出")
                self.assertFalse(win.btn_elevate.isHidden())
                self.assertEqual(win.btn_elevate.text(), "启用虚拟网卡（提权重启）")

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
                self.assertEqual(win.metrics_sparkline.sample_count, 1)

                # Test live join preview + QR + VM1 short code
                code = encode_short_invite_code(SAMPLE_URI)
                win.input_join.setPlainText(code)
                self.assertIn("HomeMesh", win.lbl_join_preview.text())
                self.assertFalse(win.lbl_short_code_preview.isHidden())
                self.assertFalse(win.qr_widget.isHidden())
                self.assertFalse(win.qr_widget.pixmap().isNull())

                # Test peer *.vm.local copy
                win._on_copy_peer_domain()
                self.assertIn("openwrt-home.vm.local", win.lbl_peer_action_status.text())

                # Incremental log append & sanitized diagnostics export
                win.append_log(f"测试日志行 1 nk={'ab' * 32}")
                self.assertIn("测试日志行 1", win.txt_logs.toPlainText())
                win._on_export_diagnostics()
                self.assertFalse(win.lbl_diag_path.isHidden())
                diag_files = list((Path(tmp) / "data").glob("diag-*.txt"))
                self.assertEqual(len(diag_files), 1)
                self.assertNotIn("ab" * 32, diag_files[0].read_text(encoding="utf-8"))
            finally:
                win.close()

            self.assertTrue((Path(tmp) / "data" / "ui_settings.json").is_file())

    def test_btn_elevate_hidden_when_admin(self) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PySide6.QtWidgets import QApplication
        from veilmesh_qt import VeilMeshMainWindow

        _app = QApplication.instance() or QApplication([])
        with tempfile.TemporaryDirectory() as tmp:
            mgr = DaemonManager(app_dir=APP_DIR, data_dir=Path(tmp) / "data")
            with patch("veilmesh_qt.is_admin", return_value=True):
                win = VeilMeshMainWindow(daemon_manager=mgr, auto_start=False, enable_tray=False)
            try:
                self.assertTrue(win.btn_elevate.isHidden())
            finally:
                win.close()


if __name__ == "__main__":
    unittest.main()
