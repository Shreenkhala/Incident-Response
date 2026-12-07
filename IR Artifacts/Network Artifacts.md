# Network Artifacts for Incident Response

The following network artifacts should be collected and analyzed during an incident response to identify malicious activity and unauthorized access:

## DNS Analysis

- **Anomalous DNS traffic and activity**
```bash
# Live capture of all DNS queries and responses (UDP/TCP 53)
sudo tcpdump -ni any port 53 -vvv

# Analyze existing PCAP for DNS queries
tshark -r capture.pcap -Y "dns.flags.response == 0" -T fields -e frame.time -e ip.src -e dns.qry.name
```

- **Unexpected DNS resolution servers**
```bash
# Linux (systemd-resolved & static resolv.conf)
resolvectl status
cat /etc/resolv.conf

# Windows (PowerShell)
Get-DnsClientServerAddress
```

- **Unauthorized DNS zone transfers**
```bash
# Detect AXFR (252) or IXFR (251) zone transfer requests in PCAP/live traffic
tshark -ni any -Y "dns.qry.type == 252 || dns.qry.type == 251" -T fields -e frame.time -e ip.src -e ip.dst -e dns.qry.name

# Search local DNS server logs for transfer events
sudo grep -iE "AXFR|IXFR|transfer" /var/log/syslog /var/log/messages /var/log/named/* 2>/dev/null
```

- **Data exfiltration through DNS**
```bash
# Flag unusually long subdomains (>50 chars) or TXT/NULL record abuse in PCAP
tshark -r capture.pcap -Y "dns.qry.name.len > 50 || dns.qry.type == 16 || dns.qry.type == 10" -T fields -e ip.src -e dns.qry.type -e dns.qry.name
```

- **Changes to host files**
```bash
# Linux: inspect contents and modification/change timestamps (mtime/ctime)
stat /etc/hosts && cat /etc/hosts

# Windows (PowerShell)
Get-Item C:\Windows\System32\drivers\etc\hosts | Select-Object FullName, LastWriteTime; Get-Content C:\Windows\System32\drivers\etc\hosts
```

---

## Remote Access Evaluation

- **Remote Desktop Protocol (RDP), virtual private network (VPN) sessions, SSH terminal connections, and other remote abilities**
```bash
# Linux: active SSH (22), RDP (3389), OpenVPN (1194), WireGuard (51820) sessions
sudo ss -tnp | grep -E ':22\b|:3389\b|:1194\b|:51820\b'
last -Faixw

# Windows (PowerShell): active RDP sessions and TCP connections
qwinsta
Get-NetTCPConnection -LocalPort 3389 -State Established
```

- **Evaluate inbound connections, unapproved third-party tools, cleartext information, and unauthorized lateral movement**
```bash
# All established TCP connections with owning PID/process
sudo ss -tnp state established

# Hunt for common unapproved RMM / tunneling tools (AnyDesk, TeamViewer, Ngrok, Chisel, ScreenConnect)
ps auxww | grep -iE "anydesk|teamviewer|ngrok|chisel|screenconnect|rustdesk|frpc"

# Review authentication logs for lateral movement / failed & accepted logins
sudo grep -iE "Accepted|Failed|session opened" /var/log/auth.log /var/log/secure 2>/dev/null
```

---

## Web and Proxy Analysis

- **Uniform Resource Identifier (URI) strings, user agent strings, and proxy enforcement actions for abusive, suspicious, or malicious website access**
```bash
# Extract HTTP method, host, full URI, and User-Agent from PCAP
tshark -r capture.pcap -Y "http.request" -T fields -e frame.time -e ip.src -e http.request.method -e http.host -e http.request.uri -e http.user_agent

# Inspect Squid / proxy access logs for denied or suspicious requests
sudo tail -n 500 /var/log/squid/access.log 2>/dev/null
```

- **Hypertext Transfer Protocol Secure/Secure Sockets Layer (HTTPS/SSL)**
```bash
# Extract TLS Server Name Indication (SNI) and certificate common names from PCAP
tshark -r capture.pcap -Y "tls.handshake.type == 1 || tls.handshake.type == 11" -T fields -e frame.time -e ip.src -e ip.dst -e tls.handshake.extensions_server_name -e x509sat.printableString
```

- **Unauthorized connections to known threat indicators**
```bash
# Dump all active IPv4/IPv6 connections and match against an IOC IP list (iocs.txt)
sudo ss -tunap | grep -Ff iocs.txt

# Check kernel conntrack table for active/recent flows matching IOCs
sudo conntrack -L 2>/dev/null | grep -Ff iocs.txt
```

---

## Legacy Protocols

- **Telnet**
```bash
# Check listening/active Telnet sockets (TCP 23) and capture traffic
sudo ss -tunap | grep ':23\b'
sudo tcpdump -ni any port 23 -A
```

- **Internet Relay Chat (IRC)**
```bash
# Check standard & TLS IRC ports (6660-6669, 6697) for C2/botnet activity
sudo ss -tunap | grep -E ':666[0-9]\b|:6697\b'
sudo tcpdump -ni any 'portrange 6660-6669 or port 6697' -A
```

- **File Transfer Protocol (FTP)**
```bash
# Check FTP control/data ports (TCP 20, 21) and capture cleartext credentials/transfers
sudo ss -tunap | grep -E ':20\b|:21\b'
sudo tcpdump -ni any 'port 20 or port 21' -A
```

---

## Traffic and Routing Analysis

- **Look for new connections on previously unused ports**
```bash
# List all listening ports with process names and PIDs
sudo ss -tulnp

# Compare current listening ports against a known baseline file
diff -u baseline_ports.txt <(sudo ss -tuln | awk 'NR>1 {print $1, $5}' | sort -u)
```

- **Look for traffic patterns related to time, frequency, and byte count of the connections**
```bash
# TCP conversation summary (packet counts, byte counts, duration) to spot exfiltration
tshark -r capture.pcap -q -z conv,tcp

# 60-second interval I/O statistics to identify periodic C2 beaconing
tshark -r capture.pcap -q -z io,stat,60
```

- **Preserve proxy logs. Add in the URI parameters to the event log if possible**
```bash
# Preserve proxy logs with timestamps intact and generate SHA-256 hash
sudo tar -czpf proxy_logs_$(date +%Y%m%d_%H%M%S).tar.gz /var/log/squid/ /var/log/nginx/ 2>/dev/null
sha256sum proxy_logs_*.tar.gz

# Verify Squid is not stripping query parameters (ensure 'strip_query_terms off' is set)
grep -i "strip_query_terms" /etc/squid/squid.conf 2>/dev/null
```

- **Disable LLMNR on the corporate network. If unable to disable, collect LLMNR (UDP port 5355) and NetBIOS-NS (UDP port 137)**
```bash
# Capture LLMNR (UDP 5355) and NetBIOS Name Service (UDP 137) broadcast/multicast queries
sudo tcpdump -ni any 'udp port 5355 or udp port 137' -vvv

# Filter LLMNR and NBNS packets in an existing PCAP
tshark -r capture.pcap -Y "llmnr || nbns" -T fields -e frame.time -e ip.src -e ip.dst -e dns.qry.name -e nbns.name

# Disable LLMNR on Linux (systemd-resolved)
sudo mkdir -p /etc/systemd/resolved.conf.d && printf "[Resolve]\nLLMNR=no\n" | sudo tee /etc/systemd/resolved.conf.d/disable-llmnr.conf && sudo systemctl restart systemd-resolved
```

- **Review changes to routing tables, such as weighting, static entries, gateways, and peer relationships**
```bash
# Linux: inspect all routing tables, policy rules, and neighbor/ARP cache
ip route show table all
ip rule show
ip neigh show

# Windows (PowerShell)
Get-NetRoute | Format-Table -AutoSize
```

These artifacts are critical for understanding the nature of network activity and detecting any signs of compromise.
