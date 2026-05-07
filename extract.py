
import statistics

from scapy.all import ARP, ICMP, IP, TCP, UDP, rdpcap
from scapy.layers.dns import DNS, DNSQR


# ── Public API ────────────────────────────────────────────────────────────────

def extract_features(pcap_file: str) -> dict:
    """
    Load packets from *pcap_file* and compute all required features.

    Returns a structured feature dictionary ready for fingerprint generation.
    On any read error the function returns _empty_features() with an error msg.
    """
    try:
        packets = rdpcap(pcap_file)
    except FileNotFoundError:
        return _empty_features(f"pcap file not found: {pcap_file}")
    except Exception as exc:
        return _empty_features(f"Failed to read pcap: {exc}")

    if not packets:
        return _empty_features("No packets captured — check Scapy permissions or target URL")

    # ── Accumulators ──────────────────────────────────────────────────────
    total_bytes        = 0
    packet_sizes: list = []
    dest_ips: set      = set()
    dns_queries: list  = []
    timestamps: list   = []
    inter_arrivals: list = []
    bytes_per_sec: dict  = {}          # raw epoch-second → byte count

    proto_counts = {
        "TCP": 0, "UDP": 0, "DNS": 0,
        "ICMP": 0, "ARP": 0, "HTTPS": 0, "Other": 0,
    }

    prev_ts = None

    # ── Per-packet loop ───────────────────────────────────────────────────
    for pkt in packets:
        pkt_len    = len(pkt)
        total_bytes += pkt_len
        packet_sizes.append(pkt_len)

        # Timestamps & inter-arrival times
        ts = float(pkt.time)
        timestamps.append(ts)
        bucket = int(ts)
        bytes_per_sec[bucket] = bytes_per_sec.get(bucket, 0) + pkt_len

        if prev_ts is not None:
            inter_arrivals.append(round(ts - prev_ts, 6))
        prev_ts = ts

        # Destination IP collection
        if IP in pkt:
            dest_ips.add(pkt[IP].dst)

        # ── Protocol classification (priority order) ──────────────────────
        if DNS in pkt:
            proto_counts["DNS"] += 1
            # Extract DNS query names (A/AAAA queries)
            if pkt.haslayer(DNSQR):
                try:
                    raw = pkt[DNSQR].qname
                    if isinstance(raw, bytes):
                        raw = raw.decode("utf-8", errors="ignore")
                    qname = (raw or "").rstrip(".")
                    if qname and qname not in dns_queries:
                        dns_queries.append(qname)
                except Exception:
                    pass
        elif ARP in pkt:
            proto_counts["ARP"] += 1
        elif IP in pkt:
            if TCP in pkt:
                # HTTPS = TCP port 443
                if pkt[TCP].dport == 443 or pkt[TCP].sport == 443:
                    proto_counts["HTTPS"] += 1
                else:
                    proto_counts["TCP"] += 1
            elif UDP in pkt:
                proto_counts["UDP"] += 1
            elif ICMP in pkt:
                proto_counts["ICMP"] += 1
            else:
                proto_counts["Other"] += 1
        else:
            proto_counts["Other"] += 1

    # ── Derived statistics ────────────────────────────────────────────────
    mean_size = round(statistics.mean(packet_sizes), 2) if packet_sizes else 0
    min_size  = min(packet_sizes) if packet_sizes else 0
    max_size  = max(packet_sizes) if packet_sizes else 0

    # Normalise timeline so it starts at second 0
    if timestamps:
        t0 = min(timestamps)
        relative_bps = {
            int(k - t0): v for k, v in bytes_per_sec.items()
        }
    else:
        relative_bps = {}

    # ── Size histogram ────────────────────────────────────────────────────
    histogram = {"0-100": 0, "101-500": 0, "501-1000": 0, "1001-1500": 0, "1500+": 0}
    for sz in packet_sizes:
        if sz <= 100:
            histogram["0-100"] += 1
        elif sz <= 500:
            histogram["101-500"] += 1
        elif sz <= 1000:
            histogram["501-1000"] += 1
        elif sz <= 1500:
            histogram["1001-1500"] += 1
        else:
            histogram["1500+"] += 1

    # Capture duration (wall-clock seconds between first and last packet)
    duration = round(max(timestamps) - min(timestamps), 2) if len(timestamps) > 1 else 0

    return {
        "total_packets":          len(packets),
        "total_bytes":            total_bytes,
        "packet_sizes":           packet_sizes,
        "mean_packet_size":       mean_size,
        "min_packet_size":        min_size,
        "max_packet_size":        max_size,
        "unique_dest_ips":        sorted(dest_ips),
        "dns_queries":            dns_queries,
        "protocol_distribution":  proto_counts,
        "inter_arrival_times":    inter_arrivals,
        "bytes_per_second":       relative_bps,
        "packet_size_histogram":  histogram,
        "capture_duration":       duration,
        "error":                  None,
    }


# ── Fallback ──────────────────────────────────────────────────────────────────

def _empty_features(error_msg: str) -> dict:
    """Return a zeroed feature dict populated with an error message."""
    return {
        "total_packets":    0,
        "total_bytes":      0,
        "packet_sizes":     [],
        "mean_packet_size": 0,
        "min_packet_size":  0,
        "max_packet_size":  0,
        "unique_dest_ips":  [],
        "dns_queries":      [],
        "protocol_distribution": {
            "TCP": 0, "UDP": 0, "DNS": 0,
            "ICMP": 0, "ARP": 0, "HTTPS": 0, "Other": 0,
        },
        "inter_arrival_times":   [],
        "bytes_per_second":      {},
        "packet_size_histogram": {
            "0-100": 0, "101-500": 0,
            "501-1000": 0, "1001-1500": 0, "1500+": 0,
        },
        "capture_duration": 0,
        "error":            error_msg,
    }