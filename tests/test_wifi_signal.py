import unittest
from unittest.mock import patch
from types import SimpleNamespace
import server

class WifiSignalTests(unittest.TestCase):
    def test_linux_reads_connected_adapter_dbm(self):
        def run(args,**kwargs):
            if args == ('iw','dev'): return SimpleNamespace(returncode=0,stdout='phy#0\n\tInterface wlan0\n')
            return SimpleNamespace(returncode=0,stdout='Connected to aa:bb:cc:dd:ee:ff (on wlan0)\n\tSSID: Home\n\tsignal: -72 dBm\n')
        with patch.object(server.sys,'platform','linux'),patch.object(server.subprocess,'run',side_effect=run): result=server.read_wifi_signal()
        self.assertEqual((result['value'],result['unit'],result['ssid'],result['bssid']),(-72,'dBm','Home','AA:BB:CC:DD:EE:FF'))
    def test_windows_percentage_is_not_converted_to_dbm(self):
        output='    Name : Wi-Fi\n    State : connected\n    SSID : Home\n    BSSID : aa:bb:cc:dd:ee:ff\n    Signal : 78%\n'
        with patch.object(server.sys,'platform','win32'),patch.object(server.os,'name','nt'),patch.object(server.subprocess,'run',return_value=SimpleNamespace(returncode=0,stdout=output)):
            result=server.read_wifi_signal()
        self.assertEqual((result['value'],result['unit'],result['ssid']),(78,'%','Home'))
    def test_missing_signal_is_error(self):
        with patch.object(server.sys,'platform','linux'),patch.object(server.subprocess,'run',return_value=SimpleNamespace(returncode=0,stdout='')):
            with self.assertRaises(OSError): server.read_wifi_signal()
if __name__=='__main__':unittest.main()
