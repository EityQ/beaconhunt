"""Synthetic labelled datasets for testing and demonstration.

``beaconhunt gen`` produces connection logs with known ground
truth so the detector (and the analyst) can be calibrated before
touching real captures:

- ``clean``   human browsing: Poisson arrivals, log-normal payloads
- ``fixed``   fixed-interval beacon (sleep timer, no jitter)
- ``jittered`` beacon with symmetric uniform jitter on the sleep
- ``mixed``   all of the above plus NTP polling and an hourly
              software-update check - the classic false positives

Generation is fully deterministic for a given ``--seed``: the same
seed always yields byte-identical output, so example captures in
the README and the test suite are reproducible.
"""

import json
import random

from .parsers import Connection

BASE_EPOCH = 1767225600.0  # 2026-01-01T00:00:00Z, fixed for determinism
KINDS = ("mixed", "clean", "fixed", "jittered")

HOST = "10.0.0.15"


def _browsing(rng, hours):
    """Human browsing to a handful of sites: Poisson arrivals."""
    sites = [("93.184.216.34", 443), ("140.82.121.6", 443),
             ("151.101.1.69", 443), ("142.250.74.14", 443),
             ("104.16.132.229", 443)]
    records = []
    labels = []
    for dst, port in sites:
        stamp = BASE_EPOCH + rng.uniform(0, 600)
        end = BASE_EPOCH + hours * 3600
        while stamp < end:
            # Exponential inter-arrivals = Poisson process, the
            # standard null model for human-initiated traffic.
            stamp += rng.expovariate(1.0 / 420.0)
            if stamp >= end:
                break
            size = int(rng.lognormvariate(9.5, 1.4))
            records.append(Connection(stamp, HOST, dst, port,
                                      max(size, 200)))
        labels.append({"src": HOST, "dst": dst, "port": port,
                       "label": "clean browsing (Poisson)"})
    return records, labels


def _beacon(rng, hours, dst, port, period, jitter, base_bytes,
            label):
    records = []
    stamp = BASE_EPOCH + rng.uniform(0, period)
    end = BASE_EPOCH + hours * 3600
    while stamp < end:
        size = int(base_bytes * rng.uniform(0.92, 1.08))
        records.append(Connection(stamp, HOST, dst, port, size))
        sleep = period * (1.0 + rng.uniform(-jitter, jitter))
        stamp += max(sleep, 1.0)
    return records, [{"src": HOST, "dst": dst, "port": port,
                      "label": label}]


def _ntp(rng, hours):
    records = []
    stamp = BASE_EPOCH + 17.0
    end = BASE_EPOCH + hours * 3600
    while stamp < end:
        records.append(Connection(stamp, HOST, "129.6.15.28", 123, 96))
        stamp += 64.0 + rng.uniform(-0.05, 0.05)
    return records, [{"src": HOST, "dst": "129.6.15.28", "port": 123,
                      "label": "NTP polling (benign periodic)"}]


def _update_check(rng, hours):
    records = []
    stamp = BASE_EPOCH + 900.0
    end = BASE_EPOCH + hours * 3600
    while stamp < end:
        records.append(Connection(
            stamp, HOST, "52.168.117.60", 443,
            int(rng.lognormvariate(11.0, 0.9))))
        stamp += 3600.0 * rng.uniform(0.85, 1.3)
    return records, [{"src": HOST, "dst": "52.168.117.60", "port": 443,
                      "label": "software update check (benign)"}]


def generate(kind="mixed", seed=42, hours=6.0):
    """Return ``(records, labels)`` for the requested dataset kind."""
    if kind not in KINDS:
        raise ValueError("unknown dataset kind: %s" % kind)
    rng = random.Random(seed)
    records, labels = [], []
    if kind in ("mixed", "clean"):
        part_records, part_labels = _browsing(rng, hours)
        records += part_records
        labels += part_labels
    if kind in ("mixed", "fixed"):
        part_records, part_labels = _beacon(
            rng, hours, "185.220.101.4", 443, period=60.0,
            jitter=0.01, base_bytes=512,
            label="fixed-interval beacon (60s)")
        records += part_records
        labels += part_labels
    if kind in ("mixed", "jittered"):
        part_records, part_labels = _beacon(
            rng, hours, "45.155.204.17", 8443, period=300.0,
            jitter=0.30, base_bytes=1024,
            label="jittered beacon (300s +/-30%)")
        records += part_records
        labels += part_labels
    if kind == "mixed":
        for builder in (_ntp, _update_check):
            part_records, part_labels = builder(rng, hours)
            records += part_records
            labels += part_labels
    records.sort(key=lambda record: record.timestamp)
    return records, labels


def render_csv(records):
    lines = ["timestamp,src,dst,port,bytes"]
    for record in records:
        lines.append("%.3f,%s,%s,%d,%d" % (
            record.timestamp, record.src, record.dst, record.port,
            record.bytes))
    return "\n".join(lines) + "\n"


def render_jsonl(records):
    lines = []
    for record in records:
        lines.append(json.dumps({
            "timestamp": round(record.timestamp, 3),
            "src": record.src,
            "dst": record.dst,
            "port": record.port,
            "bytes": record.bytes,
        }, sort_keys=True))
    return "\n".join(lines) + "\n"


ZEEK_FIELDS = ("ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h",
               "id.resp_p", "proto", "service", "duration",
               "orig_bytes", "resp_bytes", "conn_state")


def render_zeek(records):
    lines = [
        "#separator \\x09",
        "#set_separator\t,",
        "#empty_field\t(empty)",
        "#unset_field\t-",
        "#path\tconn",
        "#fields\t" + "\t".join(ZEEK_FIELDS),
        "#types\t" + "\t".join(
            ["time", "string", "addr", "port", "addr", "port",
             "enum", "string", "interval", "count", "count",
             "string"]),
    ]
    for index, record in enumerate(records):
        orig = record.bytes // 3
        resp = record.bytes - orig
        lines.append("\t".join([
            "%.6f" % record.timestamp,
            "Cbeaconhunt%06d" % index,
            record.src, str(49152 + index % 10000),
            record.dst, str(record.port),
            "tcp", "-", "0.100000",
            str(orig), str(resp), "SF",
        ]))
    lines.append("#close\t2026-01-01-06-00-00")
    return "\n".join(lines) + "\n"


RENDERERS = {"csv": render_csv, "jsonl": render_jsonl,
             "zeek": render_zeek}
