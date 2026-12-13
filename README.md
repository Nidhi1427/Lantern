# Lantern: Wi-Fi Security Analyzer

Lantern is a local network discovery and investigation application. It opens in a clearly labeled sample mode; choose **Switch to local mode** to inspect saved local scans or start a scan. Sample labels and reviews are temporary and never enter the local database.

## Run locally

Run `python server.py` and open http://127.0.0.1:8765 on the computer connected to the network. Select **Switch to local mode**, check the detected network range, and choose **Scan network**. Python 3.9 or newer is required. Linux discovery requires `ip` from iproute2. A Windows ping/ARP fallback is also available. Scan only networks you are authorized to inspect.

Run `python preview.py` and open http://127.0.0.1:8766 for the read-only demo without a scanner. The preview has no scan or database API.

The server binds to loopback. It saves scan snapshots, labels, known-device state, and alert reviews in `lantern.db`; back up that file to preserve history. Stop either server with Ctrl+C.

## Discovery and limitations

On Linux, Lantern reads the default IPv4 route and interface using iproute2. It sends UDP probes on an eligible private subnet of /24 or smaller to trigger address resolution and reads the neighbor table. The Windows fallback uses ping and ARP. It attempts TCP connections to ports 21 and 23. A successful connection may indicate FTP or Telnet; it does not confirm the protocol or compromise. The scanner can miss sleeping or isolated devices, and the neighbor cache can contain stale entries. Individual UDP and TCP failures may be suppressed. A completed scan does not prove all hosts or services were checked.

History identifies devices primarily by MAC address; address reuse, MAC randomization, and spoofing can produce misleading changes. Networks that share addresses can be mixed in history. Review alerts as evidence for investigation, not proof of compromise. Map positions and links are schematic and do not represent measured locations, signal coverage, or verified physical topology. Scans run only when requested; this is not continuous monitoring.

## Coverage survey and comparisons

Switch to local mode, upload a PNG/JPEG/WebP floor plan (or use the blank canvas), carry the laptop to a room, click that location on the plan, enter its name and choose **Measure here**. Repeat in each room. Data and the optional image stay in this browser's local storage; they are separate from the SQLite database. Removing the image does not remove readings. Earlier manually entered readings are preserved in browser storage but are not plotted as automatic measurements.

On Linux the local server requires `iw` and reads the connected adapter's dBm. On Windows it uses `netsh wlan show interfaces` and displays Windows signal percentage as reported, without converting it to dBm. The current Windows parser expects English `netsh` labels. Ethernet, disconnected Wi-Fi, missing commands, unsupported OSes, or restricted adapter access return an error instead of inventing a reading. Measurements are separated by SSID, access-point BSSID, and unit. Roaming between access points produces separate maps.

The dots mark measurements; color between nearby dots is an interpolation and does not account for walls, floor levels, interference, or changing conditions. Areas far from a reading remain unshaded. Signal thresholds are approximate, and signal strength alone does not measure throughput. The floor plan is stretched to the canvas; use one plan per survey.

Snapshot comparisons show devices observed in one scan but not another, and IP changes. Absence is not proof a device disconnected. Neighbor relationships and router security settings are not collected. What-if controls model checked ports only and never change a device or prove remediation.
