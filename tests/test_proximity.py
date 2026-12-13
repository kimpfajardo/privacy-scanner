"""Synthetic Wi-Fi and Bluetooth fixtures. No radios or OS commands required."""
import ctypes as ct
import io
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch

from privacy_scanner.proximity import BleScan, _WlanInterfaces, wifi_rssi


class SignalTests(unittest.TestCase):
    @patch("sys.platform", "linux")
    def test_kernel_signal(self):
        stats = "Inter-| sta-| Quality\n wlp2s0: 0000   65.  -45.  -256   0\n"
        with patch.object(Path, "read_text", return_value=stats), patch("subprocess.run") as run:
            self.assertEqual(wifi_rssi(), -45)
            run.assert_not_called()

    @patch("sys.platform", "linux")
    def test_iw_fallback(self):
        with (patch.object(Path, "read_text", side_effect=OSError),
              patch.object(Path, "glob", return_value=[Path("/sys/class/net/wlan0/phy80211")]),
              patch("subprocess.run") as run):
            run.return_value.returncode = 0
            run.return_value.stdout = "Connected\n\tsignal: -62 dBm\n"
            self.assertEqual(wifi_rssi(), -62)
            self.assertEqual(run.call_args.args[0], ["iw", "dev", "wlan0", "link"])
            run.return_value.stdout = "Not connected."
            self.assertIsNone(wifi_rssi())
            run.side_effect = [FileNotFoundError(), subprocess.TimeoutExpired("iw", 0.2)]
            self.assertIsNone(wifi_rssi())
            self.assertIsNone(wifi_rssi())

    @patch("sys.platform", "win32")
    def test_windows_signal_and_permissions(self):
        info = _WlanInterfaces(count=1)
        info.items[0].state = 1
        reading = ct.c_int32(-63)

        def interfaces(handle, reserved, out):
            ct.cast(out, ct.POINTER(ct.c_void_p))[0] = ct.addressof(info)
            return 0

        def query(handle, guid, opcode, reserved, size, out, kind):
            self.assertEqual(opcode, 0x10000102)
            ct.cast(size, ct.POINTER(ct.c_uint32))[0] = ct.sizeof(reading)
            ct.cast(out, ct.POINTER(ct.c_void_p))[0] = ct.addressof(reading)
            return 0

        with patch.object(ct, "windll", create=True) as dll:
            wlan = dll.wlanapi
            wlan.WlanOpenHandle.return_value = 0
            wlan.WlanEnumInterfaces.side_effect = interfaces
            wlan.WlanQueryInterface.side_effect = query
            self.assertEqual(wifi_rssi(), -63)
            self.assertEqual(wlan.WlanFreeMemory.call_count, 2)
            wlan.WlanCloseHandle.assert_called_once()
            wlan.WlanQueryInterface.side_effect = [5]  # ERROR_ACCESS_DENIED
            self.assertIsNone(wifi_rssi())
            self.assertEqual(wlan.WlanFreeMemory.call_count, 3)
            info.items[0].state = 4  # disconnected
            self.assertIsNone(wifi_rssi())
            self.assertEqual(wlan.WlanCloseHandle.call_count, 3)

    def test_failed_bluetooth_start(self):
        with patch("subprocess.Popen", side_effect=OSError("unavailable")):
            scan = BleScan()
            scan.wait(0)
            scan.stop()
            self.assertIn("unavailable", scan.error)

    def test_bluetooth_child(self):
        with patch("subprocess.Popen") as popen:
            popen.return_value.stdout = io.StringIO('{"id":"a","name":"音","rssi":-50}\n')
            popen.return_value.wait.return_value = 0
            scan = BleScan()
            scan.wait(2)
            self.assertEqual(scan.records[0]["name"], "音")
            self.assertEqual(scan.error, "")
            self.assertEqual(popen.call_args.kwargs["encoding"], "utf-8")
