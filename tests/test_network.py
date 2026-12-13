"""Synthetic local network fixtures. No live adapters or network traffic."""
import ipaddress
import json
import socket
import sys
import unittest
from unittest.mock import Mock, patch

from privacy_scanner import network

IP = "192.168.1.20"
MASK = "255.255.255.0"
NET = ipaddress.ip_network("192.168.1.0/24")
GATEWAY = "192.168.1.1"
MAC = "a0:b1:c2:d3:e4:f5"


class NetworkTests(unittest.TestCase):
    @patch.object(sys, "platform", "win32")
    @patch.object(network, "sh")
    def test_windows_adapter(self, sh):
        adapter = {"InterfaceIndex": 4, "IPAddress": ["fe80::2", IP], "IPSubnet": ["64", MASK],
                   "DefaultIPGateway": ["fe80::1", GATEWAY], "MACAddress": MAC.upper()}
        expected = ("4", IP, MASK, GATEWAY, MAC)
        sh.return_value = json.dumps(adapter)
        self.assertEqual(network.network_info(), expected)
        sh.return_value = json.dumps([dict(adapter, DefaultIPGateway=["10.1.0.1"]), adapter])
        self.assertEqual(network.network_info(), expected)
        for data in ("", "malformed", "null", json.dumps(dict(adapter, IPSubnet=None))):
            sh.return_value = data
            self.assertIsNone(network.network_info())

    @patch.object(sys, "platform", "win32")
    @patch.object(network, "sh")
    def test_windows_neighbors(self, sh):
        sh.return_value = """Interface: 192.168.1.20 --- 0x4
  192.168.1.1   A0-B1-C2-D3-E4-F5   dynamique
  192.168.1.5   00-00-00-00-00-00   invalid
  192.168.1.6   aa-bb               invalid
  192.168.2.7   aa-bb-cc-dd-ee-ff   dynamic
  192.168.1.255 ff-ff-ff-ff-ff-ff   static"""
        self.assertEqual(network.neighbors("4", IP, NET), {GATEWAY: MAC})
        sh.assert_called_once_with("arp.exe", "-a", "-N", IP)

    @patch.object(sys, "platform", "linux")
    @patch.object(network.Path, "read_text")
    def test_linux_routes(self, read):
        gw = int.from_bytes(socket.inet_aton(GATEWAY), sys.byteorder)
        read.return_value = f"""Iface Destination Gateway Flags RefCnt Use Metric Mask
tun0 00000000 00000000 0001 0 0 0 00000000
eth1 00000000 {gw:08X} 0003 0 0 100 00000000
wlan0 00000000 {gw:08X} 0003 0 0 10 00000000"""
        ioctl = Mock(side_effect=[bytes(20) + socket.inet_aton(addr) for addr in (IP, MASK)] +
                     [bytes(16) + (1).to_bytes(2, sys.byteorder) + bytes.fromhex(MAC.replace(":", ""))])
        with patch.dict(sys.modules, fcntl=Mock(ioctl=ioctl)), patch.object(socket, "socket"):
            self.assertEqual(network.network_info(), ("wlan0", IP, MASK, GATEWAY, MAC))
        with patch.object(network, "_linux_adapter", side_effect=[OSError(), (IP, MASK, MAC)]):
            self.assertEqual(network.network_info()[0], "eth1")
        read.side_effect = FileNotFoundError()
        self.assertIsNone(network.network_info())
        self.assertEqual(network.neighbors("eth1", IP, NET), {})

    @patch.object(sys, "platform", "linux")
    @patch.object(network.Path, "read_text")
    def test_linux_neighbors(self, read):
        read.return_value = f"""IP address HW type Flags HW address Mask Device
192.168.1.1 0x1 0x2 {MAC} * wlan0
192.168.1.2 0x1 0x2 {MAC} * eth0
192.168.1.3 0x1 0x0 {MAC} * wlan0
192.168.2.4 0x1 0x2 {MAC} * wlan0"""
        self.assertEqual(network.neighbors("wlan0", IP, NET), {GATEWAY: MAC})


if __name__ == "__main__":
    unittest.main()
