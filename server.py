"""Lantern local network analyzer. Run with: python server.py"""
import concurrent.futures, datetime, ipaddress, json, os, re, socket, sqlite3, subprocess, sys, threading
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

ROOT = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(ROOT, 'lantern.db')
PORTS = (21, 23)
LOCK = threading.Lock()
def now(): return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds')
def db():
    c = sqlite3.connect(DB); c.row_factory = sqlite3.Row
    c.executescript('''CREATE TABLE IF NOT EXISTS devices (id TEXT PRIMARY KEY, mac TEXT, ip TEXT, name TEXT, known INTEGER DEFAULT 0, first_seen TEXT, last_seen TEXT, services TEXT DEFAULT '[]');
    CREATE TABLE IF NOT EXISTS snapshots (id INTEGER PRIMARY KEY, scanned_at TEXT, subnet TEXT, data TEXT);
    CREATE TABLE IF NOT EXISTS findings (id INTEGER PRIMARY KEY, device_id TEXT, kind TEXT, title TEXT, observation TEXT, limitation TEXT, next_step TEXT, created_at TEXT, reviewed INTEGER DEFAULT 0);''')
    return c

def linux_interface():
    try:
        routes = json.loads(subprocess.check_output(['ip','-j','route','show','default'], text=True, timeout=5))
        interface = routes[0]['dev']
        addresses = json.loads(subprocess.check_output(['ip','-j','-4','addr','show','dev',interface], text=True, timeout=5))
        info = next(a for a in addresses[0]['addr_info'] if a.get('family') == 'inet' and a.get('scope') == 'global')
        network = ipaddress.ip_network(f"{info['local']}/{info['prefixlen']}", strict=False)
        if network.num_addresses > 256: raise ValueError('Local subnet is larger than /24; select a smaller range.')
        return str(network), info['local'], interface, routes[0].get('gateway','')
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, IndexError, StopIteration) as e:
        raise OSError('Could not detect a supported IPv4 route and interface: '+str(e)) from e

def local_network():
    if sys.platform.startswith('linux'):
        subnet, ip, _, _ = linux_interface()
        return subnet, ip
    # Connect does not send traffic; it lets the OS choose the default IPv4 interface.
    s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try: s.connect(('192.0.2.1', 1)); ip=s.getsockname()[0]
    finally: s.close()
    return str(ipaddress.ip_network(ip+'/24', strict=False)), ip

def run(*args):
    try: return subprocess.run(args, capture_output=True, text=True, timeout=8, creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0)).stdout
    except (OSError, subprocess.TimeoutExpired): return ''

def arp_entries(network):
    if sys.platform.startswith('linux'):
        _, _, interface, _ = linux_interface()
        try:
            neighbors = json.loads(subprocess.check_output(['ip','-j','neigh','show','dev',interface],text=True,timeout=5))
        except (OSError, subprocess.SubprocessError, ValueError) as e: raise OSError('Unable to read the Linux neighbor table: '+str(e)) from e
        return {n['dst']:n['lladdr'].upper() for n in neighbors if n.get('dst') and n.get('lladdr') and ipaddress.ip_address(n['dst']).version == 4 and ipaddress.ip_address(n['dst']) in network and not any(x in ('FAILED','INCOMPLETE') for x in n.get('state',[]))}
    result={}; output=run('arp','-a')
    for ip, mac in re.findall(r'\b(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})', output):
        if ipaddress.ip_address(ip) in network and mac.lower() not in ('ff-ff-ff-ff-ff-ff','00-00-00-00-00-00') and not ipaddress.ip_address(ip).is_multicast: result[ip]=mac.replace('-',':').upper()
    return result

def neighbor_states():
    if not sys.platform.startswith('linux'): return {}
    try:
        _, _, interface, _ = linux_interface()
        rows = json.loads(subprocess.check_output(['ip','-j','neigh','show','dev',interface],text=True,timeout=5))
        return {row.get('dst'): ', '.join(row.get('state', [])) or 'Unknown' for row in rows}
    except (OSError, subprocess.SubprocessError, ValueError): return {}

def ping(ip):
    if sys.platform.startswith('linux'):
        try:
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock: sock.sendto(b'',(ip,9))
        except OSError: pass
        return False
    args = ('ping','-n','1','-w','350',ip) if os.name=='nt' else ('ping','-c','1','-W','1',ip)
    try:
        return subprocess.run(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=8, creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0)).returncode == 0
    except (OSError, subprocess.TimeoutExpired): return False

def ports(ip):
    found=[]
    for port in PORTS:
        try:
            with socket.create_connection((ip,port),timeout=.25): found.append(port)
        except OSError: pass
    return found

def read_wifi_signal():
    """Read the currently connected adapter; never infer dBm from a percentage."""
    def command(*args):
        try:
            result = subprocess.run(args, capture_output=True, text=True, timeout=8, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise OSError('Wi-Fi tools are unavailable: ' + str(exc)) from exc
        if result.returncode != 0:
            raise OSError('Wi-Fi signal command failed. Check adapter access and connection.')
        return result.stdout
    if sys.platform.startswith('linux'):
        listing = command('iw', 'dev')
        interfaces = re.findall(r'^\s*Interface\s+(\S+)', listing, re.MULTILINE)
        for interface in interfaces:
            try: link = command('iw', 'dev', interface, 'link')
            except OSError: continue
            if 'Not connected' in link: continue
            strength = re.search(r'^\s*signal:\s*(-?\d+(?:\.\d+)?)\s*dBm', link, re.MULTILINE | re.IGNORECASE)
            if strength:
                ssid = re.search(r'^\s*SSID:\s*(.*)$', link, re.MULTILINE)
                bssid = re.search(r'Connected to\s+([0-9a-fA-F:]{17})', link)
                return {'value':float(strength.group(1)),'unit':'dBm','ssid':ssid.group(1).strip() if ssid else 'Unknown network','bssid':bssid.group(1).upper() if bssid else '', 'interface':interface,'measured_at':now()}
        raise OSError('No connected Wi-Fi adapter with a readable signal. Connect to Wi-Fi and make sure iw is installed.')
    if os.name == 'nt':
        output = command('netsh', 'wlan', 'show', 'interfaces')
        # Interface blocks are independent; never pair a signal from one with another SSID.
        blocks = re.split(r'(?=^\s*Name\s*:\s*)', output, flags=re.MULTILINE | re.IGNORECASE)
        for block in blocks:
            if not re.search(r'^\s*State\s*:\s*connected\s*$',block,re.MULTILINE | re.IGNORECASE): continue
            strength=re.search(r'^\s*Signal\s*:\s*(\d{1,3})\s*%',block,re.MULTILINE | re.IGNORECASE)
            if not strength: continue
            value=int(strength.group(1))
            if not 0 <= value <= 100: continue
            ssid=re.search(r'^\s*SSID\s*:\s*(.*)$',block,re.MULTILINE | re.IGNORECASE)
            bssid=re.search(r'^\s*BSSID\s*:\s*([0-9a-fA-F:]{17})',block,re.MULTILINE | re.IGNORECASE)
            interface=re.search(r'^\s*Name\s*:\s*(.*)$',block,re.MULTILINE | re.IGNORECASE)
            return {'value':value,'unit':'%','ssid':ssid.group(1).strip() if ssid else 'Unknown network','bssid':bssid.group(1).upper() if bssid else '', 'interface':interface.group(1).strip() if interface else 'Wi-Fi','measured_at':now()}
        raise OSError('No connected Wi-Fi signal was found. Connect to Wi-Fi; non-English Windows output may not be supported.')
    raise OSError('Automatic Wi-Fi readings are supported on Windows and Linux only.')

def add_finding(c, device_id, kind, title, observation, limitation, next_step, stamp):
    c.execute('INSERT INTO findings(device_id,kind,title,observation,limitation,next_step,created_at) VALUES(?,?,?,?,?,?,?)',(device_id,kind,title,observation,limitation,next_step,stamp))

def scan(subnet):
    network=ipaddress.ip_network(subnet,strict=False)
    if network.version!=4 or not network.is_private or network.num_addresses>256: raise ValueError('Choose a private IPv4 subnet no larger than /24.')
    default, local_ip=local_network()
    # Limit scans to the selected local /24, to avoid accidentally scanning remote networks.
    if not network.subnet_of(ipaddress.ip_network(default)): raise ValueError('The subnet must be within the current local /24: '+default)
    with LOCK:
        hosts=[str(i) for i in network.hosts()]
        with concurrent.futures.ThreadPoolExecutor(max_workers=64) as pool: replies=dict(zip(hosts,pool.map(ping,hosts)))
        entries=arp_entries(network)
        states=neighbor_states()
        # ARP may not contain the host itself; represent it separately without inventing a MAC.
        if ipaddress.ip_address(local_ip) in network and local_ip not in entries: entries[local_ip]=None
        with concurrent.futures.ThreadPoolExecutor(max_workers=32) as pool: service_lists=list(pool.map(ports,entries.keys()))
        # The ARP cache can contain stale entries. Require a current ping or TCP response.
        observations=[(ip,mac,services) for (ip,mac),services in zip(entries.items(),service_lists) if sys.platform.startswith('linux') or ip==local_ip or replies.get(ip) or services]
        stamp=now()
        c=db(); previous={row['id']:dict(row) for row in c.execute('SELECT * FROM devices')}; last=c.execute('SELECT data FROM snapshots ORDER BY id DESC LIMIT 1').fetchone(); previous_scan=json.loads(last['data']) if last else []; found=[]
        for ip,mac,services in observations:
            ident=mac or 'local:'+ip; old=previous.get(ident); name=(old['name'] if old else ('This computer' if ip==local_ip else 'Unidentified device'))
            if not old:
                c.execute('INSERT INTO devices VALUES(?,?,?,?,?,?,?,?)',(ident,mac,ip,name,0,stamp,stamp,json.dumps(services)))
                add_finding(c,ident,'new','New device observed',f'{ip} appeared in the scan'+(f' with MAC {mac}.' if mac else '; its MAC address was not available.'),'An unfamiliar address does not establish that a device is malicious. MAC randomization and incomplete discovery can affect identification.','Check whether you recognize this device, then label it as known.',stamp)
            else:
                if old['ip']!=ip:
                    add_finding(c,ident,'ip','Device IP address changed',f"The address associated with {mac or ident} changed from {old['ip']} to {ip}.",'DHCP commonly changes IP addresses; this observation does not indicate compromise.','Confirm the device is expected. Reserve an address if it needs a stable IP.',stamp)
                old_ports=json.loads(old['services']); new_ports=[p for p in services if p not in old_ports]
                for p in new_ports:
                    add_finding(c,ident,'service','Newly exposed service',f'A TCP connection to port {p} succeeded on {ip}.',f'A port number alone does not confirm the service or indicate compromise. Only ports {", ".join(map(str,PORTS))} are checked.','Verify the service'+(' (port 23 may indicate Telnet)' if p==23 else ' (port 21 may indicate FTP)' if p==21 else '')+' and disable it if unnecessary.',stamp)
                c.execute('UPDATE devices SET ip=?,last_seen=?,services=? WHERE id=?',(ip,stamp,json.dumps(services),ident))
            if not old:
                for p in services:
                    if p in (21,23): add_finding(c,ident,'service','A service worth checking',f'A TCP connection to port {p} succeeded on {ip}.','This port may indicate FTP or Telnet, but a successful connection alone does not identify the service or prove compromise.','Verify the service and disable it if unnecessary.',stamp)
            found.append({'id':ident,'ip':ip,'mac':mac,'services':services,'neighbor_state':states.get(ip,'Not available')})
        # A MAC change at an existing IP is a possible identity change, not proof of same device.
        for item in found:
            old_at_ip=next((v for v in previous_scan if v['ip']==item['ip'] and v['mac'] and item['mac'] and v['mac']!=item['mac']),None)
            if old_at_ip:
                add_finding(c,item['id'],'mac','Different MAC at an address',f"{item['ip']} was previously associated with {old_at_ip['mac']} and is now associated with {item['mac']}.",'The address may have been reassigned to a different device, or MAC randomization may be in use.','Check your router and identify the device before drawing conclusions.',stamp)
        c.execute('INSERT INTO snapshots(scanned_at,subnet,data) VALUES(?,?,?)',(stamp,str(network),json.dumps(found)));c.commit();c.close()
    return get_state()

def get_state():
    c=db(); devices=[dict(r) for r in c.execute('SELECT * FROM devices ORDER BY first_seen')]; findings=[dict(r) for r in c.execute('SELECT * FROM findings ORDER BY id DESC')]; snapshots=[dict(r) for r in c.execute('SELECT * FROM snapshots ORDER BY id')];c.close()
    for d in devices: d['services']=json.loads(d['services'])
    for s in snapshots: s['data']=json.loads(s['data'])
    try:
        subnet,ip=local_network(); interface=linux_interface()[2] if sys.platform.startswith('linux') else 'Default interface'; gateway=linux_interface()[3] if sys.platform.startswith('linux') else ''
    except OSError: subnet,ip,interface,gateway='','','',''
    return {'interface':interface,'gateway':gateway,'devices':devices,'findings':findings,'snapshots':snapshots,'default_subnet':subnet,'local_ip':ip,'checked_ports':PORTS}

class Handler(SimpleHTTPRequestHandler):
    def __init__(self,*a,**kw): super().__init__(*a,directory=ROOT,**kw)
    def log_message(self,*a): pass
    def reply(self,status,data):
        body=json.dumps(data).encode();self.send_response(status);self.send_header('Content-Type','application/json');self.send_header('Cache-Control','no-store');self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
    def do_GET(self):
        if urlparse(self.path).path=='/api/state': return self.reply(200,get_state())
        if urlparse(self.path).path=='/api/wifi-signal':
            try: return self.reply(200,read_wifi_signal())
            except OSError as e: return self.reply(503,{'error':str(e)})
        if urlparse(self.path).path not in ('/','/index.html','/style.css','/app.js'): return self.send_error(404)
        return super().do_GET()
    def do_POST(self):
        origin=self.headers.get('Origin','')
        if origin not in (f'http://127.0.0.1:{self.server.server_port}',f'http://localhost:{self.server.server_port}'): return self.reply(403,{'error':'Invalid origin'})
        try:
            length=int(self.headers.get('Content-Length','0'))
            if length>4096: raise ValueError('Request too large')
            data=json.loads(self.rfile.read(length)); path=urlparse(self.path).path
            if path=='/api/scan': return self.reply(200,scan(data.get('subnet','')))
            c=db()
            if path=='/api/device':
                name=str(data.get('name','')).strip()
                if not name or len(name)>80: raise ValueError('Enter a name of up to 80 characters.')
                c.execute('UPDATE devices SET name=?,known=1 WHERE id=?',(name,data.get('id')))
            elif path=='/api/review': c.execute('UPDATE findings SET reviewed=? WHERE id=?',(1 if data.get('reviewed',True) else 0,data.get('id')))
            else: return self.reply(404,{'error':'Not found'})
            c.commit();c.close();return self.reply(200,get_state())
        except (ValueError, KeyError, OSError, json.JSONDecodeError) as e: return self.reply(400,{'error':str(e)})
if __name__=='__main__':
    db().close(); server=ThreadingHTTPServer(('127.0.0.1',8765),Handler); print('Lantern is running at http://127.0.0.1:8765',flush=True);server.serve_forever()
