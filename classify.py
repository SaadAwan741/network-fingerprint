"""
classify.py — Traffic Classification Module
=============================================
Rule-based classifier that assigns one of five behaviour labels to a
captured network fingerprint, along with a confidence score (0.0–1.0)
and human-readable reason strings.

Labels
------
  Streaming    — high volume, large packets, TCP-heavy
  Social Media — many small packets, many unique IPs
  Static       — low packet count and byte volume
  API-Heavy    — tiny fast packets, HTTPS dominant
  Unknown      — insufficient signal
"""


# ── Public API ────────────────────────────────────────────────────────────────

def classify_traffic(features: dict) -> dict:
 
    # ── Unpack features ───────────────────────────────────────────────────
    total_bytes   = features.get("total_bytes", 0)
    total_packets = features.get("total_packets", 0)
    mean_size     = features.get("mean_packet_size", 0)
    unique_ips    = len(features.get("unique_dest_ips", []))
    dns_count     = len(features.get("dns_queries", []))
    duration      = max(features.get("capture_duration", 1) or 1, 1)  # avoid /0
    proto         = features.get("protocol_distribution", {})
    site_url      = (features.get("_site_url") or "").lower()

    tcp_count   = proto.get("TCP",   0)
    https_count = proto.get("HTTPS", 0)
    udp_count   = proto.get("UDP",   0)
    total_proto = max(sum(proto.values()), 1)

    # Derived ratios
    tcp_ratio    = (tcp_count + https_count) / total_proto
    https_ratio  = https_count / total_proto
    bytes_per_sec = total_bytes / duration

    inter_times = features.get("inter_arrival_times", [])
    avg_iat = (sum(inter_times) / len(inter_times)) if inter_times else 1.0

    scores: dict = {}   # label → (score, reasons_list)

    # ── Streaming ─────────────────────────────────────────────────────────
    s_score = 0.0
    s_reasons: list = []
    if total_bytes > 900_000:
        s_score += 0.40
        s_reasons.append(f"Very high data volume ({total_bytes:,} bytes)")
    elif total_bytes > 400_000:
        s_score += 0.20
        s_reasons.append(f"High data volume ({total_bytes:,} bytes)")
    if mean_size > 950:
        s_score += 0.25
        s_reasons.append(f"Large mean packet size ({mean_size:.0f} B)")
    elif mean_size > 700:
        s_score += 0.12
        s_reasons.append(f"Above-average packet size ({mean_size:.0f} B)")
    if tcp_ratio > 0.70:
        s_score += 0.20
        s_reasons.append(f"TCP-dominant ({tcp_ratio*100:.0f}% of traffic)")
    if bytes_per_sec > 80_000:
        s_score += 0.15
        s_reasons.append(f"High throughput ({bytes_per_sec/1000:.1f} KB/s)")
    scores["Streaming"] = (min(s_score, 1.0), s_reasons)

    # ── Social Media ──────────────────────────────────────────────────────
    sm_score = 0.0
    sm_reasons: list = []
    if total_packets > 200:
        sm_score += 0.25
        sm_reasons.append(f"High packet count ({total_packets:,} packets)")
    elif total_packets > 80:
        sm_score += 0.10
        sm_reasons.append(f"Moderate packet count ({total_packets} packets)")
    if mean_size < 400:
        sm_score += 0.25
        sm_reasons.append(f"Small mean packet size ({mean_size:.0f} B)")
    if unique_ips > 10:
        sm_score += 0.30
        sm_reasons.append(f"Many unique IPs ({unique_ips} servers contacted)")
    elif unique_ips > 5:
        sm_score += 0.15
        sm_reasons.append(f"Several unique IPs ({unique_ips} servers contacted)")
    if 0.25 < https_ratio < 0.85:
        sm_score += 0.20
        sm_reasons.append("Mixed HTTP/HTTPS protocol usage")
    scores["Social Media"] = (min(sm_score, 1.0), sm_reasons)

    # ── Static Content ────────────────────────────────────────────────────
    st_score = 0.0
    st_reasons: list = []
    if total_packets < 80:
        st_score += 0.30
        st_reasons.append(f"Low packet count ({total_packets} packets)")
    if total_bytes < 75_000:
        st_score += 0.30
        st_reasons.append(f"Low total data ({total_bytes:,} bytes)")
    if unique_ips <= 3:
        st_score += 0.20
        st_reasons.append(f"Very few unique IPs ({unique_ips})")
    if dns_count <= 2:
        st_score += 0.20
        st_reasons.append(f"Minimal DNS queries ({dns_count})")
    scores["Static"] = (min(st_score, 1.0), st_reasons)

    # ── API-Heavy ─────────────────────────────────────────────────────────
    api_score = 0.0
    api_reasons: list = []
    if mean_size < 200:
        api_score += 0.30
        api_reasons.append(f"Very small packets ({mean_size:.0f} B avg)")
    elif mean_size < 400:
        api_score += 0.15
        api_reasons.append(f"Small packets ({mean_size:.0f} B avg)")
    if https_ratio > 0.60:
        api_score += 0.35
        api_reasons.append(f"HTTPS-dominant ({https_ratio*100:.0f}%)")
    if total_packets >= 100 and mean_size < 700:
        api_score += 0.20
        api_reasons.append(f"High request/response packet count ({total_packets})")
    if avg_iat < 0.05:
        api_score += 0.25
        api_reasons.append(f"Very fast request cycles (avg {avg_iat*1000:.1f} ms between packets)")
    elif avg_iat < 0.15:
        api_score += 0.10
        api_reasons.append(f"Fast packet cadence ({avg_iat*1000:.1f} ms avg IAT)")
    if unique_ips <= 5:
        api_score += 0.10
        api_reasons.append(f"Concentrated server set ({unique_ips} unique IPs)")
    scores["API-Heavy"] = (min(api_score, 1.0), api_reasons)

    # ── Select best label ─────────────────────────────────────────────────
    best_label   = max(scores, key=lambda k: scores[k][0])
    best_score, best_reasons = scores[best_label]

    all_scores = {k: round(v[0], 2) for k, v in scores.items()}

    # ── Weak domain-hint fallback ─────────────────────────────────────────
    # Used when rules are inconclusive (score < 0.50) OR when a weak
    # "Static" win is clearly wrong based on the domain name.
    if (best_score < 0.50 or best_label == "Static") and site_url:
        _social_domains = (
            "twitter.com", "x.com", "instagram.com",
            "facebook.com", "tiktok.com", "linkedin.com", "reddit.com",
        )
        _stream_domains = (
            "youtube.com", "netflix.com", "primevideo.com",
            "twitch.tv", "hulu.com", "disneyplus.com", "vimeo.com",
        )
        if any(d in site_url for d in _social_domains):
            return {
                "label":      "Social Media",
                "confidence": 0.55,
                "reasons":    ["Low traffic signal; domain matches known social-media platform"],
                "all_scores": all_scores,
            }
        if any(d in site_url for d in _stream_domains):
            return {
                "label":      "Streaming",
                "confidence": 0.55,
                "reasons":    ["Low traffic signal; domain matches known streaming platform"],
                "all_scores": all_scores,
            }

    # ── Minimum confidence threshold ──────────────────────────────────────
    if best_score < 0.25:
        return {
            "label":      "Unknown",
            "confidence": round(best_score, 2),
            "reasons":    ["Insufficient signal to classify traffic pattern"],
            "all_scores": all_scores,
        }

    return {
        "label":      best_label,
        "confidence": round(best_score, 2),
        "reasons":    best_reasons,
        "all_scores": all_scores,
    }
