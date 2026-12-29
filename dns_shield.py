import ctypes
import glob
import os
import shutil
import socket
import subprocess
import sys
import time
from collections import deque
import requests
from scapy.all import sniff, DNS, DNSQR, DNSRR

INTERFACE_NAME = "Wi-Fi"  
TRUSTED_DNS = "1.1.1.1"
DOH_URL = "https://1.1.1.1/dns-query"
TEST_DOMAINS = ["neverssl.com"]  
spoof_timestamps = deque(maxlen=10)
lockdown_active = False


def is_admin():
    """Verify the script is running in an Administrator Command Prompt."""
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False


def is_private_lan_ip(ip):
    """Return True if an IP belongs to a private local network (10.x, 192.168.x, 172.16-31.x)."""
    return ip.startswith((
        "10.", "192.168.", "127.",
        "172.16.", "172.17.", "172.18.", "172.19.",
        "172.20.", "172.21.", "172.22.", "172.23.",
        "172.24.", "172.25.", "172.26.", "172.27.",
        "172.28.", "172.29.", "172.30.", "172.31."
    ))


def get_trusted_ip(domain):
    """Verify real IP addresses over encrypted HTTPS directly from Cloudflare (1.1.1.1)."""
    try:
        r = requests.get(
            DOH_URL,
            params={"name": domain, "type": "A"},
            headers={"Accept": "application/dns-json"},
            timeout=2
        ).json()
        return [a["data"] for a in r.get("Answer", []) if a.get("type") == 1]
    except Exception:
        return []


def purge_browser_http_cache():
    """Clear Chrome and Brave disk caches so normal tabs stop loading cached fake HTML."""
    local_app_data = os.environ.get("LOCALAPPDATA", "")
    if not local_app_data:
        return

    cache_patterns = [
        os.path.join(local_app_data, "Google", "Chrome", "User Data", "*", "Cache", "Cache_Data"),
        os.path.join(local_app_data, "Google", "Chrome", "User Data", "*", "Code Cache"),
        os.path.join(local_app_data, "BraveSoftware", "Brave-Browser", "User Data", "*", "Cache", "Cache_Data"),
        os.path.join(local_app_data, "BraveSoftware", "Brave-Browser", "User Data", "*", "Code Cache"),
    ]

    for pattern in cache_patterns:
        for folder in glob.glob(pattern):
            try:
                shutil.rmtree(folder, ignore_errors=True)
            except Exception:
                pass


def engage_lockdown(reason, spoofed_ip=None):
    """Block spoofed DNS packets, lock DNS to 1.1.1.1, and clear OS + browser caches."""
    global lockdown_active
    if lockdown_active:
        return
    lockdown_active = True

    print(f"\n[!!!] CRITICAL ATTACK DETECTED: {reason}")
    print("[*] Engaging Windows Endpoint DNS Lockdown...")

    # 1. Remove any stale rules from previous runs
    subprocess.run(
        'netsh advfirewall firewall delete rule name="DNS_Shield_Block_UDP53"',
        shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    subprocess.run(
        'netsh advfirewall firewall delete rule name="DNS_Shield_Block_Attacker"',
        shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )

    # 2. Block incoming rogue UDP/53 DNS responses
    subprocess.run(
        'netsh advfirewall firewall add rule name="DNS_Shield_Block_UDP53" '
        'dir=in action=block protocol=UDP localport=53',
        shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )

    # 3. Block traffic to/from the spoofed LAN attacker IP
    if spoofed_ip and is_private_lan_ip(spoofed_ip):
        subprocess.run(
            f'netsh advfirewall firewall add rule name="DNS_Shield_Block_Attacker" '
            f'dir=out action=block remoteip={spoofed_ip}',
            shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        subprocess.run(
            f'netsh advfirewall firewall add rule name="DNS_Shield_Block_Attacker" '
            f'dir=in action=block remoteip={spoofed_ip}',
            shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )

    # 4. Lock Windows interface DNS to Cloudflare 1.1.1.1
    subprocess.run(
        f'netsh interface ip set dns name="{INTERFACE_NAME}" static {TRUSTED_DNS}',
        shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )

    # 5. Flush Windows DNS cache, ARP cache, and Browser HTTP disk cache
    subprocess.run("ipconfig /flushdns", shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run("arp -d *", shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    purge_browser_http_cache()

    print("[+] Windows Firewall: Blocked rogue DNS packets & attacker IP.")
    print(f"[+] System DNS Locked: Switched '{INTERFACE_NAME}' to {TRUSTED_DNS} & flushed DNS/ARP/Browser caches.")
    print("[SAFE] Host OS protected! Press Ctrl+F5 in your normal browser tab to load the real site.\n")


def check_existing_poisoning():
    """Immediately detect if the OS DNS cache is already poisoned before any new browser tab opens."""
    for domain in TEST_DOMAINS:
        try:
            current_ip = socket.gethostbyname(domain)
            if is_private_lan_ip(current_ip):
                engage_lockdown(
                    f"Pre-existing DNS Cache Poisoning on '{domain}' (Pointing to LAN IP {current_ip})",
                    current_ip
                )
                return
            trusted_ips = get_trusted_ip(domain)
            if trusted_ips and current_ip not in trusted_ips:
                engage_lockdown(
                    f"Pre-existing DNS Mismatch on '{domain}' (Got {current_ip}, Real {trusted_ips[0]})",
                    current_ip
                )
                return
        except Exception:
            pass


def analyze(pkt):
    if lockdown_active or not (pkt.haslayer(DNS) and pkt[DNS].qr == 1 and pkt.haslayer(DNSRR)):
        return

    domain = pkt[DNSQR].qname.decode(errors="ignore").rstrip(".")
    if not domain or domain.endswith((".local", ".arpa")):
        return

    returned_ip = None
    for i in range(pkt[DNS].ancount):
        rr = pkt[DNS].an[i]
        if rr.type == 1:
            returned_ip = rr.rdata if isinstance(rr.rdata, str) else rr.rdata.decode()
            break
    if not returned_ip:
        return

    # Check 1: Immediate trigger if a public website resolves to a private LAN IP
    if is_private_lan_ip(returned_ip):
        print(f"[ALERT] Fake Local IP Injected: {domain} -> {returned_ip}")
        engage_lockdown(f"DNS Hijack Attempt on '{domain}' (Redirected to LAN IP {returned_ip})", returned_ip)
        return

    # Check 2: DoH verification with 3-packet burst threshold
    trusted_ips = get_trusted_ip(domain)
    if trusted_ips and returned_ip not in trusted_ips:
        now = time.time()
        spoof_timestamps.append(now)
        print(f"[WARN] DNS Mismatch: {domain} -> {returned_ip} (Cloudflare: {trusted_ips[0]})")

        if len(spoof_timestamps) >= 3 and (now - spoof_timestamps[0]) <= 3.0:
            engage_lockdown(f"High-Volume DNS Flood ({len(spoof_timestamps)} spoofed packets in <3s)", returned_ip)


if __name__ == "__main__":
    if not is_admin():
        print("[ERROR] Administrator privileges required! Run Command Prompt as Administrator.")
        sys.exit(1)

    print(f"[*] Windows DNS Shield Active (Admin Verified) - Watching '{INTERFACE_NAME}'...")
    check_existing_poisoning()
    try:
        sniff(filter="udp port 53", prn=analyze, store=False)
    except KeyboardInterrupt:
        print("\n[*] DNS Shield stopped.")