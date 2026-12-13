"""Synthetic host privacy facts. Run python -m unittest tests.test_checks."""
import json
import subprocess
import unittest
from unittest.mock import patch

from privacy_scanner import checks

IP = "192.168.1.28"
ROUTER = "192.168.1.1"


class HostChecks(unittest.TestCase):
    @patch("privacy_scanner.checks.subprocess.run")
    def test_command_unavailable(self, run):
        for error in (FileNotFoundError(), PermissionError(), subprocess.TimeoutExpired("ss", 8)):
            run.side_effect = error
            self.assertEqual(checks.sh("ss"), "")

    @patch("sys.platform", "linux")
    @patch("privacy_scanner.checks.sh")
    def test_linux(self, sh):
        def output(*args):
            if args[0] == "nmcli":
                if "wifi" in args:
                    self.assertEqual(args[-2:], ("--rescan", "no"))
                    return ":WPA3\n*:WPA2 WPA3\n"
                return "IP4.DNS[1]:192.168.1.1\nDHCP4.OPTION[4]:dhcp_server_identifier = 192.168.1.1\n"
            return {"ufw": "Status: active\n",
                    "ss": "State Recv-Q Send-Q Local Address:Port Peer Address:Port\n"
                          "LISTEN 0 128 127.0.0.1:990 *:*\nLISTEN 0 128 [::]:22 [::]:*\n"
                          "LISTEN 0 128 192.168.1.28:5000 *:*\nLISTEN 0 128 192.168.2.1:80 *:*\n"}[args[0]]
        sh.side_effect = output
        facts = checks.gather("wlan0", IP)
        self.assertEqual(facts, {"wifi": "WPA2 WPA3", "dns": [ROUTER], "dhcp": ROUTER,
                                 "ports": {22, 5000}, "firewall": True})
        self.assertNotIn("AirPlay", str(checks.exposure(facts)))
        self.assertIsNone(checks.linux_ports("State\nunexpected", IP))

    @patch("sys.platform", "win32")
    @patch("privacy_scanner.checks.sh")
    def test_windows(self, sh):
        sh.side_effect = [json.dumps({"description": "Adapter 2", "ports": [3389, 3389],
                                     "dhcp": ROUTER, "dns": [ROUTER], "firewall": "False"}),
                          "Name : Other\nDescription : Adapter 1\nAuthentication : Open\n"
                          "Name : Main\nDescription : Adapter 2\nAuthentication : WPA3-Personal\n"]
        facts = checks.gather("9", IP)
        self.assertEqual(facts, {"wifi": "WPA3-Personal", "dns": [ROUTER], "dhcp": ROUTER,
                                 "ports": {3389}, "firewall": False})
        firewall, listener = checks.exposure(facts)
        self.assertIn("Windows Security", firewall.fix)
        self.assertEqual(listener.level, checks.HIGH)

    @patch("privacy_scanner.checks.sh", return_value="")
    def test_incomplete(self, sh):
        for os_name, iface in [("win32", "9"), ("linux", "wlp0")]:
            with patch("sys.platform", os_name):
                facts = checks.gather(iface, IP)
                self.assertEqual([f.level for f in checks.exposure(facts)], [checks.UNKNOWN] * 2)
        sh.side_effect = ['{"firewall":"NotConfigured","ports":null}', '']
        self.assertIsNone(checks.windows_facts("9", IP)["firewall"])
        sh.reset_mock()
        checks.windows_facts("9; invalid", IP)
        checks.windows_facts("9", "invalid IP")
        sh.assert_not_called()
