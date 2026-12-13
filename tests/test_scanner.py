import json, os, tempfile, unittest
from unittest.mock import patch
import server

class ScanTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.old_db=server.DB; server.DB=os.path.join(self.tmp.name,'test.db')
    def tearDown(self): server.DB=self.old_db; self.tmp.cleanup()
    def perform(self, entries, ports):
        with patch.object(server,'local_network',return_value=('192.168.1.0/24','192.168.1.2')), patch.object(server,'ping',return_value=True), patch.object(server,'arp_entries',return_value=entries), patch.object(server,'ports',return_value=ports):
            return server.scan('192.168.1.0/28')
    def test_history_and_findings(self):
        a=self.perform({'192.168.1.10':'AA:BB:CC:DD:EE:FF'},[])
        b=self.perform({'192.168.1.11':'AA:BB:CC:DD:EE:FF'},[21])
        self.assertEqual(len(b['snapshots']),2)
        self.assertTrue(any(f['kind']=='ip' for f in b['findings']))
        self.assertTrue(any(f['kind']=='service' and 'port 21' in f['observation'] for f in b['findings']))
        device=next(d for d in b['devices'] if d['mac']=='AA:BB:CC:DD:EE:FF')
        self.assertEqual(device['ip'],'192.168.1.11')
        self.assertEqual(device['first_seen'],next(d for d in a['devices'] if d['id']==device['id'])['first_seen'])
    def test_rejects_public_and_oversized_ranges(self):
        for subnet in ('8.8.8.0/24','192.168.0.0/16'):
            with self.assertRaises(ValueError): server.scan(subnet)
    def test_linux_neighbor_parsing(self):
        neighbors=[{'dst':'192.168.1.4','lladdr':'aa:bb:cc:dd:ee:ff','state':['STALE']},{'dst':'192.168.1.5','state':['FAILED']}]
        with patch.object(server.sys,'platform','linux'),patch.object(server,'linux_interface',return_value=('192.168.1.0/24','192.168.1.2','wlan0','192.168.1.1')),patch.object(server.subprocess,'check_output',return_value=json.dumps(neighbors)):
            import ipaddress
            self.assertEqual(server.arp_entries(ipaddress.ip_network('192.168.1.0/24')),{'192.168.1.4':'AA:BB:CC:DD:EE:FF'})
if __name__=='__main__': unittest.main()
