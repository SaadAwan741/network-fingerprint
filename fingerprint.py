from datetime import datetime, timezone


# ── Fingerprint Builder ───────────────────────────────────────────────────────

def generate_fingerprint(site_url: str, features: dict, behavior: dict) -> dict:
    """
    Combine the site URL, extracted network features, and classification
    result into a single, JSON-serialisable fingerprint dictionary.

    Args:
        site_url : Original URL that was analysed
        features : Output dict from extract.extract_features()
        behavior : Output dict from classify.classify_traffic()

    Returns:
        Complete fingerprint dict matching the FR-4 specification.
    """
    proto_dist  = features.get("protocol_distribution", {})
    top_protocol = (
        max(proto_dist, key=lambda k: proto_dist[k])
        if any(v > 0 for v in proto_dist.values())
        else "Unknown"
    )

    fingerprint = {
        # ── Identity ──────────────────────────────────────────────────────
        "site_url":           site_url,
        "capture_timestamp":  datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),

        # ── Volume ────────────────────────────────────────────────────────
        "total_packets":      features.get("total_packets", 0),
        "total_bytes":        features.get("total_bytes", 0),
        "capture_duration_sec": features.get("capture_duration", 0),

        # ── Packet size statistics ─────────────────────────────────────────
        "mean_packet_size":   features.get("mean_packet_size", 0),
        "min_packet_size":    features.get("min_packet_size", 0),
        "max_packet_size":    features.get("max_packet_size", 0),

        # ── Network topology ──────────────────────────────────────────────
        "unique_ips":         features.get("unique_dest_ips", []),
        "unique_ip_count":    len(features.get("unique_dest_ips", [])),
        "dns_queries":        features.get("dns_queries", []),
        "dns_query_count":    len(features.get("dns_queries", [])),

        # ── Protocol breakdown ────────────────────────────────────────────
        "top_protocol":          top_protocol,
        "protocol_distribution": proto_dist,

        # ── Timing / visualisation data ────────────────────────────────────
        "bytes_per_second":       features.get("bytes_per_second", {}),
        "packet_size_histogram":  features.get("packet_size_histogram", {}),
        "inter_arrival_times":    features.get("inter_arrival_times", [])[:200],  # cap for JSON size

        # ── Classification ────────────────────────────────────────────────
        "behavior_label":      behavior.get("label", "Unknown"),
        "behavior_confidence": behavior.get("confidence", 0.0),
        "behavior_reasons":    behavior.get("reasons", []),
        "all_scores":          behavior.get("all_scores", {}),

        # ── Error passthrough ─────────────────────────────────────────────
        "capture_error": features.get("error"),
    }

    return fingerprint


# ── Comparison Builder ────────────────────────────────────────────────────────

def compare_fingerprints(fp_a: dict, fp_b: dict) -> dict:
    """
    Build a structured comparison summary between two fingerprints.

    Returns:
        dict with keys:
          fingerprint_a, fingerprint_b — original fingerprints
          differences                  — delta metrics
    """
    def safe_diff(a, b) -> float | None:
        """Absolute numeric difference, or None if either value is missing."""
        try:
            return round(abs(float(a) - float(b)), 2)
        except (TypeError, ValueError):
            return None

    differences = {
        "total_bytes_diff":       safe_diff(fp_a.get("total_bytes"),       fp_b.get("total_bytes")),
        "total_packets_diff":     safe_diff(fp_a.get("total_packets"),     fp_b.get("total_packets")),
        "unique_ip_count_diff":   safe_diff(fp_a.get("unique_ip_count"),   fp_b.get("unique_ip_count")),
        "mean_packet_size_diff":  safe_diff(fp_a.get("mean_packet_size"),  fp_b.get("mean_packet_size")),
        "dns_query_count_diff":   safe_diff(fp_a.get("dns_query_count"),   fp_b.get("dns_query_count")),
        "behavior_match":         fp_a.get("behavior_label") == fp_b.get("behavior_label"),
        "behavior_label_a":       fp_a.get("behavior_label"),
        "behavior_label_b":       fp_b.get("behavior_label"),
    }

    return {
        "fingerprint_a": fp_a,
        "fingerprint_b": fp_b,
        "differences":   differences,
    }