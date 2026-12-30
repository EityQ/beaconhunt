"""Flow grouping and beaconing scoring.

Connections are grouped by ``(src, dst, port)`` and each group with
enough events is scored 0-100 from five independent evidence
components (see the README Methodology section for the rationale
and the false-positive discussion):

===========  =====  ==============================================
component    weight evidence
===========  =====  ==============================================
regularity     30   inter-arrival CV vs the Poisson null (CV ~ 1)
coherence      25   segmented Rayleigh phase coherence
robustness     15   MAD-based robust CV (outlier-resistant check)
payload        15   byte-count regularity / modal size fraction
persistence    15   connection count and observation span
===========  =====  ==============================================

No single component can reach the "likely beacon" band alone; a
flow must be regular in timing *and* payload *and* persistent.
Known periodic services (NTP, DNS, Kerberos...) are annotated, not
suppressed: the analyst decides, the tool explains.
"""

import math
from collections import defaultdict

from . import stats

# Ports whose legitimate traffic is periodic by design.  A high
# score on one of these is expected behaviour, not an incident.
KNOWN_PERIODIC_PORTS = {
    53: "DNS (resolver polling / cache refresh is periodic)",
    88: "Kerberos (ticket renewal is periodic)",
    123: "NTP (time synchronisation polls on a fixed interval)",
    161: "SNMP (management polling is periodic)",
    389: "LDAP (directory replication / keepalive)",
    636: "LDAPS (directory replication / keepalive)",
    1812: "RADIUS (accounting updates are periodic)",
}

VERDICT_BANDS = (
    (75, "likely beacon"),
    (55, "suspicious periodicity"),
    (35, "weak periodicity"),
    (0, "unlikely"),
)

DEFAULT_MIN_EVENTS = 8


def verdict_for(score):
    for threshold, label in VERDICT_BANDS:
        if score >= threshold:
            return label
    return "unlikely"


def group_flows(records):
    """Group connection records by (src, dst, port)."""
    flows = defaultdict(list)
    for record in records:
        flows[(record.src, record.dst, record.port)].append(record)
    for group in flows.values():
        group.sort(key=lambda record: record.timestamp)
    return dict(flows)


def _regularity_points(cv):
    # CV ~ 0: metronome.  CV ~ 0.12: +/-20% uniform jitter.
    # CV ~ 0.29: +/-50% uniform jitter.  CV ~ 1: Poisson process.
    # Linear ramp saturating at CV = 0.6 (beyond any plausible
    # configured jitter, still well under the Poisson null).
    return 30.0 * stats.clamp(1.0 - cv / 0.6)


def _coherence_points(coherence, count):
    # Subtract the uniform-phase noise floor (~1/sqrt(n)) so small
    # samples do not earn points for chance alignment.
    floor = 1.0 / math.sqrt(max(count, 1))
    adjusted = stats.clamp((coherence - floor) / (1.0 - floor))
    return 25.0 * adjusted


def _robustness_points(robust_cv):
    return 15.0 * stats.clamp(1.0 - robust_cv / 0.6)


def _payload_points(byte_cv, modal):
    size_regularity = stats.clamp(1.0 - byte_cv / 0.8)
    return 15.0 * (0.6 * size_regularity + 0.4 * modal)


def _persistence_points(count, span_seconds, median_interval):
    # Count: log-scaled, saturating at 200 connections.
    count_part = stats.clamp(math.log10(max(count, 1))
                             / math.log10(200))
    # Span: how many median intervals the flow survived; a beacon
    # that ran for 50+ cycles is a different beast from a burst.
    cycles = span_seconds / median_interval if median_interval > 0 else 0
    span_part = stats.clamp(cycles / 50.0)
    return 15.0 * (0.6 * count_part + 0.4 * span_part)


def analyze_flow(src, dst, port, records):
    """Score one (src, dst, port) flow. Returns a result dict."""
    timestamps = [record.timestamp for record in records]
    sizes = [record.bytes for record in records]
    intervals = stats.inter_arrival_times(timestamps)
    count = len(records)
    span = timestamps[-1] - timestamps[0] if count > 1 else 0.0

    median_interval = stats.median(intervals)
    mean_interval = stats.mean(intervals)
    cv = stats.coefficient_of_variation(intervals)
    robust_cv = stats.robust_cv(intervals)
    coherence = stats.segmented_phase_coherence(timestamps)
    autocorr, autocorr_lag = stats.max_autocorrelation(intervals)
    jitter = stats.jitter_estimate(intervals)
    byte_cv = stats.coefficient_of_variation(sizes)
    modal = stats.modal_fraction(sizes)

    components = {
        "regularity": round(_regularity_points(cv), 2),
        "coherence": round(_coherence_points(coherence, count), 2),
        "robustness": round(_robustness_points(robust_cv), 2),
        "payload": round(_payload_points(byte_cv, modal), 2),
        "persistence": round(
            _persistence_points(count, span, median_interval), 2),
    }
    score = round(sum(components.values()), 1)
    score = max(0.0, min(100.0, score))

    evidence = []
    evidence.append(
        "%d connections over %s, median interval %s"
        % (count, _human_duration(span),
           _human_duration(median_interval)))
    if cv < 0.05:
        evidence.append(
            "inter-arrival CV %.3f: near-metronome timing "
            "(Poisson/human traffic sits near 1.0)" % cv)
    elif cv < 0.35:
        evidence.append(
            "inter-arrival CV %.3f: consistent with a sleep timer "
            "plus ~%.0f%% jitter" % (cv, jitter * 100))
    else:
        evidence.append(
            "inter-arrival CV %.3f: irregular, human-like timing" % cv)
    if coherence >= 0.7:
        evidence.append(
            "phase coherence R=%.2f: events align to a consistent "
            "phase of the cycle" % coherence)
    elif coherence >= 0.4:
        evidence.append(
            "phase coherence R=%.2f: partial phase alignment"
            % coherence)
    else:
        evidence.append(
            "phase coherence R=%.2f: no meaningful phase alignment"
            % coherence)
    if abs(autocorr) >= 0.5 and autocorr_lag:
        evidence.append(
            "interval autocorrelation %.2f at lag %d: successive "
            "sleeps are predictable from earlier ones"
            % (autocorr, autocorr_lag))
    if byte_cv < 0.2:
        evidence.append(
            "payload sizes regular (CV %.2f, most common size %.0f%% "
            "of connections): fixed-size check-ins" % (byte_cv,
                                                       modal * 100))
    elif byte_cv >= 0.8:
        evidence.append(
            "payload sizes highly variable (CV %.2f): content "
            "transfer, not fixed check-ins" % byte_cv)

    known_service = KNOWN_PERIODIC_PORTS.get(port)
    if known_service:
        evidence.append(
            "note: port %d is %s - periodicity here is expected; "
            "verify the destination is your real server"
            % (port, known_service))

    return {
        "src": src,
        "dst": dst,
        "port": port,
        "connections": count,
        "first_seen": timestamps[0],
        "last_seen": timestamps[-1],
        "span_seconds": round(span, 3),
        "median_interval_seconds": round(median_interval, 3),
        "mean_interval_seconds": round(mean_interval, 3),
        "interval_cv": round(cv, 4),
        "interval_robust_cv": round(robust_cv, 4),
        "phase_coherence": round(coherence, 4),
        "interval_autocorrelation": round(autocorr, 4),
        "autocorrelation_lag": autocorr_lag,
        "jitter_estimate": round(jitter, 4),
        "payload_cv": round(byte_cv, 4),
        "payload_modal_fraction": round(modal, 4),
        "median_bytes": stats.median(sizes),
        "known_periodic_service": known_service,
        "components": components,
        "score": score,
        "verdict": verdict_for(score),
        "evidence": evidence,
    }


def analyze(records, min_events=DEFAULT_MIN_EVENTS):
    """Score every flow in ``records``; return (results, skipped).

    ``results`` is sorted by descending score.  ``skipped`` counts
    flows below ``min_events`` connections, where timing statistics
    are not meaningful.
    """
    flows = group_flows(records)
    results = []
    skipped = 0
    for (src, dst, port), group in flows.items():
        if len(group) < min_events:
            skipped += 1
            continue
        results.append(analyze_flow(src, dst, port, group))
    results.sort(key=lambda item: (-item["score"], item["src"],
                                   item["dst"], item["port"]))
    return results, skipped


def _human_duration(seconds):
    if seconds < 1:
        return "%.2fs" % seconds
    if seconds < 90:
        return "%.1fs" % seconds
    if seconds < 5400:
        return "%.1fm" % (seconds / 60.0)
    if seconds < 172800:
        return "%.1fh" % (seconds / 3600.0)
    return "%.1fd" % (seconds / 86400.0)
