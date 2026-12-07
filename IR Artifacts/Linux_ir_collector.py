#!/usr/bin/env python3
"""
Linux Incident Response Artifact Collector (Python 3, Stdlib Only)
Collects volatile, system, network, persistence, log, security, and permission artifacts.
"""

import argparse
import glob
import hashlib
import logging
import os
import shutil
import socket
import subprocess
import sys
from datetime import datetime
from zipfile import ZipFile, ZIP_DEFLATED

MAX_LOG_SIZE = 10 * 1024 * 1024  # 10 MB per log file


class Utils:
    @staticmethod
    def run_cmd(cmd, output_file, logger, timeout=120):
        """Execute a command safely and write stdout/stderr to a file."""
        cmd_str = " ".join(cmd) if isinstance(cmd, list) else cmd
        logger.info(f"Running: {cmd_str}")
        try:
            result = subprocess.run(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=timeout,
                errors="replace",
            )
            with open(output_file, "w", encoding="utf-8", errors="replace") as f:
                f.write(result.stdout)
                if result.stderr:
                    f.write("\n--- STDERR ---\n")
                    f.write(result.stderr)
            return True
        except FileNotFoundError:
            logger.warning(f"Command not found: {cmd[0]}")
        except subprocess.TimeoutExpired:
            logger.error(f"Command timed out ({timeout}s): {cmd_str}")
        except Exception as e:
            logger.error(f"Failed running {cmd_str}: {e}")
        return False

    @staticmethod
    def zip_paths(paths, zip_path, logger, max_size=None):
        """Archive a list of files into a zip archive."""
        added = 0
        with ZipFile(zip_path, "w", compression=ZIP_DEFLATED, allowZip64=True) as zf:
            for path in set(paths):
                if not os.path.isfile(path) or os.path.islink(path):
                    continue
                try:
                    if max_size and os.path.getsize(path) > max_size:
                        logger.debug(f"Skipping large file (> {max_size}B): {path}")
                        continue
                    zf.write(path, arcname=path.lstrip("/"))
                    added += 1
                except Exception as e:
                    logger.debug(f"Could not archive {path}: {e}")
        logger.info(f"Archived {added} files -> {os.path.basename(zip_path)}")

    @staticmethod
    def sha256_file(filepath):
        h = hashlib.sha256()
        try:
            with open(filepath, "rb") as f:
                for chunk in iter(lambda: f.read(65536), b""):
                    h.update(chunk)
            return h.hexdigest()
        except Exception:
            return None


class LiveCollector:
    """Collects volatile process, memory, network, kernel, and security state."""

    def __init__(self, out_dir, logger):
        self.out_dir = os.path.join(out_dir, "live")
        os.makedirs(self.out_dir, exist_ok=True)
        self.logger = logger

    def collect_processes_and_memory(self):
        cmds = {
            "processes_full.txt": ["ps", "auxww"],
            "process_tree.txt": ["ps", "auxf"],
            "pstree.txt": ["pstree", "-a", "-p", "-u"],
            "kernel_modules.txt": ["lsmod"],
            "open_files_lsof.txt": ["lsof", "-n", "-P"],
            "memory_info.txt": ["cat", "/proc/meminfo"],
            "vmstat.txt": ["vmstat", "-s"],
        }
        for fname, cmd in cmds.items():
            Utils.run_cmd(cmd, os.path.join(self.out_dir, fname), self.logger)

    def collect_network(self):
        cmds = {
            "ss_connections.txt": ["ss", "-tulpna"],
            "netstat_connections.txt": ["netstat", "-apetuln"],
            "ip_addr.txt": ["ip", "a"],
            "ip_route.txt": ["ip", "route", "show", "table", "all"],
            "arp_table.txt": ["ip", "neigh", "show"],
            "iptables_rules.txt": ["iptables", "-L", "-n", "-v", "--line-numbers"],
            "nftables_rules.txt": ["nft", "list", "ruleset"],
            "ufw_status.txt": ["ufw", "status", "verbose"],
            "dns_resolvectl.txt": ["resolvectl", "status"],
            "dns_cache_stats.txt": ["resolvectl", "statistics"],
        }
        for fname, cmd in cmds.items():
            Utils.run_cmd(cmd, os.path.join(self.out_dir, fname), self.logger)

    def collect_users_and_packages(self):
        cmds = {
            "system_info.txt": ["uname", "-a"],
            "os_release.txt": ["cat", "/etc/os-release"],
            "logged_in_users.txt": ["w"],
            "last_logins.txt": ["last", "-Faixw"],
            "lastlog.txt": ["lastlog"],
            "packages_dpkg.txt": ["dpkg", "-l"],
            "packages_rpm.txt": ["rpm", "-qa"],
        }
        for fname, cmd in cmds.items():
            Utils.run_cmd(cmd, os.path.join(self.out_dir, fname), self.logger)

    def collect_kernel_boot_and_security(self):
        cmds = {
            "dmesg.txt": ["dmesg", "-T"],
            "journalctl_recent.txt": ["journalctl", "-n", "5000", "--no-pager"],
            "selinux_status.txt": ["sestatus", "-v"],
            "apparmor_status.txt": ["aa-status"],
            "systemd_services.txt": ["systemctl", "list-unit-files", "--type=service"],
            "systemd_timers.txt": ["systemctl", "list-timers", "--all"],
        }
        for fname, cmd in cmds.items():
            Utils.run_cmd(cmd, os.path.join(self.out_dir, fname), self.logger)


class ArtifactDumper:
    """Collects static files: configs, persistence, histories, logs, and IDS/AV data."""

    def __init__(self, out_dir, logger):
        self.out_dir = os.path.join(out_dir, "dumps")
        os.makedirs(self.out_dir, exist_ok=True)
        self.logger = logger
        self.homes = self._get_user_homes()

    def _get_user_homes(self):
        homes = []
        if os.path.isfile("/etc/passwd"):
            with open("/etc/passwd", "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    parts = line.strip().split(":")
                    if len(parts) >= 6 and os.path.isdir(parts[5]):
                        homes.append(parts[5])
        return list(set(homes))

    def collect_users_and_histories(self):
        files = [
            "/etc/passwd",
            "/etc/shadow",
            "/etc/group",
            "/etc/gshadow",
            "/etc/sudoers",
            "/etc/hosts",
            "/etc/resolv.conf",
            "/etc/profile",
            "/etc/bash.bashrc",
        ]
        files.extend(glob.glob("/etc/sudoers.d/*"))

        for home in self.homes:
            for pattern in [
                ".bash_history",
                ".zsh_history",
                ".sh_history",
                ".bashrc",
                ".profile",
                ".ssh/authorized_keys",
                ".ssh/known_hosts",
                ".ssh/config",
            ]:
                files.extend(glob.glob(os.path.join(home, pattern)))

        Utils.zip_paths(files, os.path.join(self.out_dir, "users_and_histories.zip"), self.logger)

    def collect_persistence(self):
        files = ["/etc/crontab", "/etc/rc.local"]
        search_dirs = [
            "/etc/cron.d",
            "/etc/cron.daily",
            "/etc/cron.hourly",
            "/etc/cron.weekly",
            "/etc/cron.monthly",
            "/var/spool/cron",
            "/etc/init.d",
            "/etc/systemd/system",
            "/etc/profile.d",
        ]
        for d in search_dirs:
            if os.path.isdir(d):
                for root, _, fnames in os.walk(d):
                    files.extend(os.path.join(root, fn) for fn in fnames)

        Utils.zip_paths(files, os.path.join(self.out_dir, "persistence.zip"), self.logger)

    def collect_logs_and_boot(self):
        files = [
            "/boot/grub/grub.cfg",
            "/boot/grub2/grub.cfg",
            "/etc/default/grub",
        ]
        log_dirs = [
            "/var/log",
            "/var/log/audit",
            "/var/log/clamav",
            "/var/log/suricata",
            "/var/log/snort",
            "/var/ossec/logs",  # Wazuh / OSSEC
        ]
        for d in log_dirs:
            if os.path.isdir(d):
                for root, _, fnames in os.walk(d):
                    files.extend(os.path.join(root, fn) for fn in fnames)

        Utils.zip_paths(
            files,
            os.path.join(self.out_dir, "logs_and_boot.zip"),
            self.logger,
            max_size=MAX_LOG_SIZE,
        )


class FileSystemScanner:
    """Collects SUID/SGID binaries, world-writable paths, recent files, and binary hashes."""

    def __init__(self, out_dir, logger, recent_days=7):
        self.out_dir = os.path.join(out_dir, "filesystem")
        os.makedirs(self.out_dir, exist_ok=True)
        self.logger = logger
        self.recent_days = str(recent_days)

    def scan_permissions_and_recent(self):
        cmds = {
            "suid_sgid_files.txt": ["find", "/", "-xdev", "-type", "f", "-perm", "/6000", "-ls"],
            "world_writable_files.txt": ["find", "/", "-xdev", "-type", "f", "-perm", "-0002", "-ls"],
            "world_writable_dirs.txt": ["find", "/", "-xdev", "-type", "d", "-perm", "-0002", "-ls"],
            f"modified_last_{self.recent_days}d.txt": [
                "find", "/", "-xdev", "-type", "f", "-mtime", f"-{self.recent_days}", "-ls"
            ],
        }
        for fname, cmd in cmds.items():
            Utils.run_cmd(cmd, os.path.join(self.out_dir, fname), self.logger, timeout=300)

    def hash_critical_binaries(self):
        self.logger.info("Computing SHA-256 hashes for critical system binaries...")
        target_dirs = ["/bin", "/sbin", "/usr/bin", "/usr/sbin"]
        out_path = os.path.join(self.out_dir, "binary_sha256_hashes.txt")
        with open(out_path, "w", encoding="utf-8") as out:
            for d in target_dirs:
                if not os.path.isdir(d):
                    continue
                for entry in sorted(os.listdir(d)):
                    full = os.path.join(d, entry)
                    if os.path.isfile(full) and not os.path.islink(full):
                        digest = Utils.sha256_file(full)
                        if digest:
                            out.write(f"{digest}  {full}\n")


def setup_logger(out_dir, debug=False):
    logger = logging.getLogger("LinuxIR")
    logger.setLevel(logging.DEBUG if debug else logging.INFO)
    fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s")

    fh = logging.FileHandler(os.path.join(out_dir, "collector.log"), encoding="utf-8")
    fh.setFormatter(fmt)
    logger.addHandler(fh)

    sh = logging.StreamHandler(sys.stdout)
    sh.setFormatter(fmt)
    logger.addHandler(sh)
    return logger


def write_evidence_manifest(out_dir, logger):
    """Generate SHA-256 manifest of all collected artifacts for chain of custody."""
    manifest_path = os.path.join(out_dir, "SHA256_MANIFEST.txt")
    logger.info("Generating SHA-256 evidence manifest...")
    with open(manifest_path, "w", encoding="utf-8") as mf:
        for root, _, files in os.walk(out_dir):
            for fname in sorted(files):
                fpath = os.path.join(root, fname)
                if fpath == manifest_path:
                    continue
                digest = Utils.sha256_file(fpath)
                rel = os.path.relpath(fpath, out_dir)
                mf.write(f"{digest}  {rel}\n")


def package_collection(out_dir, dest_dir, logger):
    base_name = os.path.basename(out_dir)
    zip_path = os.path.join(dest_dir, f"{base_name}.zip")
    logger.info(f"Packaging final archive -> {zip_path}")
    with ZipFile(zip_path, "w", compression=ZIP_DEFLATED, allowZip64=True) as zf:
        for root, _, files in os.walk(out_dir):
            for fname in files:
                fpath = os.path.join(root, fname)
                zf.write(fpath, arcname=os.path.relpath(fpath, out_dir))
    shutil.rmtree(out_dir)
    print(f"\n[+] Collection complete: {zip_path}")


def main():
    if os.geteuid() != 0:
        print("[!] Run this script as root (sudo) to collect all IR artifacts.")
        sys.exit(1)

    parser = argparse.ArgumentParser(description="Linux Incident Response Artifact Collector")
    parser.add_argument(
        "--profile",
        choices=["fast", "all"],
        default="fast",
        help="'fast' collects live data + dumps; 'all' adds filesystem scans & binary hashing.",
    )
    parser.add_argument("--output-dir", default="./ir_output", help="Directory to store output zip")
    parser.add_argument("--days", type=int, default=7, help="Lookback days for recently modified files")
    parser.add_argument("--debug", action="store_true", help="Enable debug logging")
    args = parser.parse_args()

    hostname = socket.gethostname()
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    os.makedirs(args.output_dir, exist_ok=True)
    work_dir = os.path.join(args.output_dir, f"IR_{hostname}_{timestamp}")
    os.makedirs(work_dir, exist_ok=True)

    logger = setup_logger(work_dir, args.debug)
    logger.info(f"Starting Linux IR collection (profile={args.profile}) on {hostname}")

    # 1. Volatile / Live Data
    live = LiveCollector(work_dir, logger)
    live.collect_processes_and_memory()
    live.collect_network()
    live.collect_users_and_packages()
    live.collect_kernel_boot_and_security()

    # 2. Static Dumps (Users, Persistence, Logs, Boot)
    dumper = ArtifactDumper(work_dir, logger)
    dumper.collect_users_and_histories()
    dumper.collect_persistence()
    dumper.collect_logs_and_boot()

    # 3. Heavy Filesystem Scans (only in 'all' profile)
    if args.profile == "all":
        fs = FileSystemScanner(work_dir, logger, recent_days=args.days)
        fs.scan_permissions_and_recent()
        fs.hash_critical_binaries()

    write_evidence_manifest(work_dir, logger)
    package_collection(work_dir, args.output_dir, logger)


if __name__ == "__main__":
    main()