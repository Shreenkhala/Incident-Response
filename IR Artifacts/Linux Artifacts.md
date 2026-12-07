# Linux Artifacts for Incident Response

In an incident response scenario, the following Linux artifacts should be collected to analyze and respond effectively:

## Process and Memory Information

- **Running Processes**
```bash
ps auxww
```

- **Parent-Child Process Trees**
```bash
ps auxf
# Or using pstree:
pstree -apu
```

- **Memory Dumps**
```bash
# Capture full physical RAM using Microsoft AVML (recommended)
sudo ./avml /tmp/memory.lime

# Volatile memory statistics
cat /proc/meminfo
```

- **Active Kernel Modules**
```bash
lsmod
```

---

## User and Software Data

- **Users and Groups (`/etc/passwd`, `/etc/shadow`, `/etc/group`)**
```bash
cat /etc/passwd /etc/group
sudo cat /etc/shadow
```

- **Installed Packages**
```bash
# Debian / Ubuntu
dpkg -l

# RHEL / CentOS / Rocky
rpm -qa
```

- **System Logs (`/var/log/`)**
```bash
sudo ls -la /var/log/
```

---

## Network Information

- **Established Connections**
```bash
sudo ss -tunap | grep ESTAB
```

- **Listening Ports**
```bash
sudo ss -tulnp
```

- **Firewall Rules**
```bash
# iptables
sudo iptables -L -n -v --line-numbers

# nftables
sudo nft list ruleset

# UFW (Ubuntu/Debian)
sudo ufw status verbose
```

- **DNS Cache**
```bash
resolvectl status
resolvectl statistics
```

---

## Filesystem and Persistence Mechanisms

- **Scheduled Cron Jobs**
```bash
sudo cat /etc/crontab
sudo ls -la /etc/cron.* /var/spool/cron/crontabs/ 2>/dev/null
```

- **Recently Modified or Created Files (Last 7 Days)**
```bash
sudo find / -xdev -type f -mtime -7 -ls 2>/dev/null
```

- **File Integrity Checks (`sha256sum`)**
```bash
sha256sum /bin/* /sbin/* /usr/bin/* /usr/sbin/* 2>/dev/null > binary_hashes.sha256
```

- **Auto-start Entries (`systemd`, `rc.local`, Init Scripts)**
```bash
systemctl list-unit-files --type=service --state=enabled
ls -la /etc/init.d/ /etc/rc.local 2>/dev/null
```

---

## Relevant Logs and Execution Traces

- **Command History (`~/.bash_history`, ZSH history)**
```bash
sudo grep -H "" /home/*/.bash_history /root/.bash_history /home/*/.zsh_history /root/.zsh_history 2>/dev/null
```

- **Audit Logs (`auditd`)**
```bash
sudo ausearch -ts recent
sudo ls -la /var/log/audit/
```

- **System Logs (`journalctl`, `syslog`, `messages`)**
```bash
sudo journalctl -n 1000 --no-pager
sudo tail -n 500 /var/log/syslog /var/log/messages 2>/dev/null
```

---

## Security and Intrusion Detection

- **SELinux Logs**
```bash
sestatus -v
sudo ausearch -m avc -ts recent
```

- **Anti-virus and Intrusion Detection Logs**
```bash
sudo ls -la /var/log/clamav/ /var/log/suricata/ /var/log/snort/ /var/ossec/logs/ 2>/dev/null
```

---

## Kernel and Boot

- **Kernel Logs (`dmesg`)**
```bash
sudo dmesg -T
```

- **Boot Logs & GRUB Configurations**
```bash
sudo cat /var/log/boot.log
sudo cat /boot/grub/grub.cfg /boot/grub2/grub.cfg /etc/default/grub 2>/dev/null
```

---

## File and Directory Permissions

- **World-Writable Files and Directories**
```bash
sudo find / -xdev \(-type f -o -type d\) -perm -0002 -ls 2>/dev/null
```

- **SUID/SGID File Listings**
```bash
sudo find / -xdev -type f -perm /6000 -ls 2>/dev/null
```

These artifacts help identify malicious activity, persistence mechanisms, network connections, and unauthorized access. They provide a foundation for effective analysis and response to incidents.
