"""
capture.py — Packet Capture Module
====================================
Uses Scapy to sniff live packets while triggering realistic HTTP(S) traffic
to the target site. Filters to only relevant IPs (target + CDN resources).

Requires Administrator / root privileges for raw socket access.
"""

import os
import re
import socket
import threading
import time
from urllib.parse import urlparse, urljoin

import requests
from scapy.all import IP, sniff, wrpcap
from scapy.layers.dns import DNS, DNSQR, DNSRR


# ── DNS / IP Resolution ───────────────────────────────────────────────────────

def resolve_ips(hostname: str, max_ips: int = 30) -> set:
    """
    Resolve all IP addresses (IPv4 + IPv6) for a given hostname.
    Returns a set of IP strings.
    """
    ips = set()
    try:
        for result in socket.getaddrinfo(hostname, None):
            ips.add(result[4][0])
            if len(ips) >= max_ips:
                break
    except Exception:
        pass
    return ips


def resolve_hostnames(hostnames: list, max_ips: int = 80) -> set:
    """Batch-resolve a list of hostnames into a flat set of IPs."""
    ips: set = set()
    for h in hostnames:
        ips |= resolve_ips(h, max_ips=max_ips - len(ips))
        if len(ips) >= max_ips:
            break
    return ips


# ── Resource URL Extraction ───────────────────────────────────────────────────

def extract_resource_urls(base_url: str, html: str, max_urls: int = 20) -> list:
    """
    Pull absolute URLs of embedded resources (scripts, stylesheets, images)
    from raw HTML text using regex — no external HTML parser needed.
    Same-origin resources are prioritised.
    """
    if not html:
        return []

    candidates: set = set()
    for attr in ("src", "href"):
        for m in re.finditer(
            rf"""\b{attr}\s*=\s*["']([^"']+)["']""", html, flags=re.IGNORECASE
        ):
            candidates.add(m.group(1).strip())

    abs_urls: list = []
    for u in candidates:
        if not u or u.startswith(("data:", "javascript:", "#")):
            continue
        full = urljoin(base_url, u)
        if full.startswith(("http://", "https://")):
            abs_urls.append(full)

    # Prioritise same-origin, then cross-origin
    base_host = urlparse(base_url).hostname or ""
    same  = [u for u in abs_urls if (urlparse(u).hostname or "") == base_host]
    other = [u for u in abs_urls if (urlparse(u).hostname or "") != base_host]
    ordered = same + other

    # De-duplicate while preserving order
    seen: set = set()
    result: list = []
    for u in ordered:
        if u not in seen:
            seen.add(u)
            result.append(u)
            if len(result) >= max_urls:
                break
    return result


def hosts_from_urls(urls: list, max_hosts: int = 25) -> list:
    """Extract unique hostnames from a list of URLs."""
    seen: set = set()
    hosts: list = []
    for u in urls:
        try:
            h = (urlparse(u).hostname or "").lower()
        except Exception:
            continue
        if h and h not in seen:
            seen.add(h)
            hosts.append(h)
            if len(hosts) >= max_hosts:
                break
    return hosts


# ── HTTP Traffic Generator ────────────────────────────────────────────────────

def send_page_load_traffic(url: str, budget_sec: float = 9.0):
    """
    Simulate a realistic browser page-load within the time budget:
      1. Fetch base HTML
      2. Fetch up to 20 embedded resources (JS, CSS, images)
    All errors are silently swallowed so the capture is never interrupted.
    """
    headers = {"User-Agent": "Mozilla/5.0 (NetworkFingerprintTool/2.0)"}
    deadline = time.time() + max(1.0, budget_sec)

    try:
        sess = requests.Session()

        # ── Base page ─────────────────────────────────────────────────────
        resp = sess.get(url, timeout=8, allow_redirects=True, headers=headers)
        html = ""
        ct   = (resp.headers.get("content-type") or "").lower()
        if "text/html" in ct:
            html = resp.text[:300_000]   # cap parsing to 300 KB

        # ── Special-case: YouTube — hit a watch page for more traffic ─────
        try:
            host = (urlparse(resp.url).hostname or "").lower()
        except Exception:
            host = ""
        if "youtube.com" in host and time.time() < deadline:
            try:
                sess.get(
                    "https://www.youtube.com/watch?=dQw4w9WgXcQ",
                    timeout=6, headers=headers
                )
            except Exception:
                pass

        # ── Embedded resources ────────────────────────────────────────────
        for res_url in extract_resource_urls(resp.url, html, max_urls=20):
            if time.time() >= deadline:
                break
            try:
                sess.get(res_url, timeout=4, allow_redirects=True, headers=headers)
            except Exception:
                pass

    except Exception:
        pass


# ── Main Capture Function ─────────────────────────────────────────────────────

def capture_packets(url: str, duration: int = 10, output_file: str = "pcap_files/capture.pcap") -> dict:
    """
    Core capture routine.

    Steps:
      1. Pre-resolve target host IPs
      2. Start Scapy sniffer in background thread (BPF: 'ip or udp port 53')
      3. Pre-fetch base HTML to expand IP allowlist via DNS answers
      4. Trigger full page-load traffic in another thread
      5. Wait for sniffer to finish
      6. Write relevant packets to .pcap
      7. Return capture metadata dict

    Args:
        url         : Target URL (must be http/https)
        duration    : Capture window in seconds (default 10)
        output_file : Path for the .pcap output file

    Returns:
        dict with pcap_file, packet_count, target_ips, target_hosts, duration
    """
    parsed    = urlparse(url)
    base_host = (parsed.hostname or "").lower()

    # Sets that grow dynamically as we discover CDN / sub-domain IPs
    allow_hosts: set = {base_host} if base_host else set()
    allow_ips:   set = resolve_ips(base_host) if base_host else set()

    captured_packets: list = []
    capture_done = threading.Event()

    # ── Per-packet callback ───────────────────────────────────────────────
    def packet_handler(pkt):
        """
        Accept a packet if:
          - It is an IP packet AND its src/dst is in our growing allow_ips set
          - OR it is a DNS packet (always captured to track queries & expand IPs)
        """
        if DNS in pkt:
            # Always store DNS packets for query extraction
            if pkt not in captured_packets:
                captured_packets.append(pkt)

            # Dynamically expand allow_ips from DNS responses
            try:
                dns = pkt[DNS]
                qname = None
                if dns.qd and isinstance(dns.qd, DNSQR):
                    raw = dns.qd.qname
                    if isinstance(raw, bytes):
                        raw = raw.decode("utf-8", errors="ignore")
                    qname = (raw or "").rstrip(".").lower()

                # Learn answers only when the query is for a host we care about
                if qname and (
                    qname == base_host
                    or qname in allow_hosts
                    or qname.endswith("." + base_host)
                ):
                    allow_hosts.add(qname)
                    if dns.an:
                        for i in range(int(dns.ancount or 0)):
                            try:
                                rr = dns.an[i]
                                if isinstance(rr, DNSRR) and rr.rdata:
                                    # rdata for A record is an int/str; skip CNAME (bytes/str)
                                    if isinstance(rr.rdata, (bytes, str)):
                                        continue
                                    allow_ips.add(str(rr.rdata))
                            except Exception:
                                pass
            except Exception:
                pass

        elif IP in pkt:
            src = pkt[IP].src
            dst = pkt[IP].dst
            if src in allow_ips or dst in allow_ips:
                captured_packets.append(pkt)

    # ── Sniffer thread ────────────────────────────────────────────────────
    def run_sniffer():
        """Run Scapy sniff(); BPF stays broad, Python-level filter narrows it."""
        sniff(
            filter="ip or udp port 53",
            prn=packet_handler,
            timeout=duration,
            store=False,
        )
        capture_done.set()

    sniffer_thread = threading.Thread(target=run_sniffer, daemon=True)
    sniffer_thread.start()

    # Small delay to let the sniffer initialise before we generate traffic
    time.sleep(0.6)

    # ── Pre-fetch: expand allowlist BEFORE heavy load ─────────────────────
    try:
        headers = {"User-Agent": "Mozilla/5.0 (NetworkFingerprintTool/2.0)"}
        r0 = requests.get(url, timeout=6, allow_redirects=True, headers=headers)
        ct0 = (r0.headers.get("content-type") or "").lower()
        if "text/html" in ct0:
            res_urls   = extract_resource_urls(r0.url, r0.text[:300_000], max_urls=30)
            res_hosts  = hosts_from_urls(res_urls, max_hosts=25)
            allow_hosts.update(res_hosts)
            allow_ips  |= resolve_hostnames(res_hosts, max_ips=80)
    except Exception:
        pass

    # ── Traffic generation thread ─────────────────────────────────────────
    traffic_thread = threading.Thread(
        target=send_page_load_traffic,
        args=(url, max(1.0, duration - 1.0)),
        daemon=True,
    )
    traffic_thread.start()

    # Wait for sniffer to finish (+ 5 s grace)
    capture_done.wait(timeout=duration + 5)

    # ── Write .pcap ───────────────────────────────────────────────────────
    if captured_packets:
        os.makedirs(os.path.dirname(output_file) or ".", exist_ok=True)
        wrpcap(output_file, captured_packets)

    return {
        "pcap_file":     output_file,
        "packet_count":  len(captured_packets),
        "target_ips":    sorted(allow_ips)[:80],
        "target_hosts":  sorted(allow_hosts)[:50],
        "duration":      duration,
    }