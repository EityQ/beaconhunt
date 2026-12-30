"""Input parsers: CSV, JSON lines and Zeek ``conn.log``.

Every parser normalises its input into a list of :class:`Connection`
records with an epoch timestamp, source, destination, destination
port and a total byte count (originator + responder where both are
known).  Column names are matched flexibly so exports from common
tools work without preprocessing.  Malformed lines are counted and
skipped rather than aborting the whole analysis; a file with no
usable records at all is an error the caller reports.
"""

import csv
import io
import json
from collections import namedtuple
from datetime import datetime, timezone

Connection = namedtuple(
    "Connection", ["timestamp", "src", "dst", "port", "bytes"])

# Accepted spellings for each logical field, lower-cased.
FIELD_ALIASES = {
    "timestamp": ("timestamp", "ts", "time", "datetime", "date",
                  "start_time", "starttime", "epoch"),
    "src": ("src", "src_ip", "source", "source_ip", "orig_h",
            "id.orig_h", "client", "client_ip", "local_ip"),
    "dst": ("dst", "dst_ip", "dest", "destination", "destination_ip",
            "resp_h", "id.resp_h", "server", "server_ip", "remote_ip",
            "host"),
    "port": ("port", "dst_port", "dest_port", "destination_port",
             "dport", "resp_p", "id.resp_p", "server_port",
             "remote_port"),
    "bytes": ("bytes", "total_bytes", "byte_count", "size",
              "bytes_total", "octets"),
    "orig_bytes": ("orig_bytes", "src_bytes", "bytes_out", "sent",
                   "upload"),
    "resp_bytes": ("resp_bytes", "dst_bytes", "bytes_in", "received",
                   "download"),
}

FORMATS = ("auto", "csv", "jsonl", "zeek")


class ParseError(ValueError):
    """Raised when input cannot be recognised or yields no records."""


def parse_timestamp(value):
    """Parse an epoch number or ISO-8601 string into epoch seconds."""
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value).strip()
    if not text:
        raise ValueError("empty timestamp")
    try:
        return float(text)
    except ValueError:
        pass
    candidate = text.replace("Z", "+00:00").replace(" ", "T", 1)
    try:
        moment = datetime.fromisoformat(candidate)
    except ValueError:
        raise ValueError("unrecognised timestamp: %r" % text)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.timestamp()


def _field_map(names):
    """Map logical field -> actual column name for a header row."""
    lowered = {}
    for name in names:
        if name is not None:
            lowered.setdefault(str(name).strip().lower(), name)
    mapping = {}
    for logical, aliases in FIELD_ALIASES.items():
        for alias in aliases:
            if alias in lowered:
                mapping[logical] = lowered[alias]
                break
    return mapping


def _to_connection(row, mapping):
    """Build a Connection from a dict row, or raise ValueError."""
    def get(logical):
        key = mapping.get(logical)
        if key is None:
            return None
        value = row.get(key)
        if value is None or (isinstance(value, str)
                             and value.strip() in ("", "-", "(empty)")):
            return None
        return value

    raw_ts = get("timestamp")
    src = get("src")
    dst = get("dst")
    if raw_ts is None or src is None or dst is None:
        raise ValueError("missing timestamp/src/dst")
    timestamp = parse_timestamp(raw_ts)

    raw_port = get("port")
    try:
        port = int(float(raw_port)) if raw_port is not None else 0
    except (TypeError, ValueError):
        port = 0

    total = get("bytes")
    if total is not None:
        try:
            byte_count = int(float(total))
        except (TypeError, ValueError):
            byte_count = 0
    else:
        byte_count = 0
        for logical in ("orig_bytes", "resp_bytes"):
            part = get(logical)
            if part is not None:
                try:
                    byte_count += int(float(part))
                except (TypeError, ValueError):
                    pass
    return Connection(timestamp, str(src).strip(), str(dst).strip(),
                      port, max(byte_count, 0))


def parse_csv(text):
    """Parse CSV text with a header row. Returns (records, skipped)."""
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        raise ParseError("CSV input has no header row")
    mapping = _field_map(reader.fieldnames)
    for required in ("timestamp", "src", "dst"):
        if required not in mapping:
            raise ParseError(
                "CSV header %s has no recognisable %s column"
                % (reader.fieldnames, required))
    records, skipped = [], 0
    for row in reader:
        if not row or all(v is None or str(v).strip() == ""
                           for v in row.values()):
            continue
        try:
            records.append(_to_connection(row, mapping))
        except ValueError:
            skipped += 1
    return records, skipped


def parse_jsonl(text):
    """Parse JSON-lines text (one object per line)."""
    records, skipped = [], 0
    mapping = None
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            skipped += 1
            continue
        if not isinstance(obj, dict):
            skipped += 1
            continue
        if mapping is None:
            mapping = _field_map(list(obj.keys()))
            for required in ("timestamp", "src", "dst"):
                if required not in mapping:
                    raise ParseError(
                        "JSON objects have no recognisable %s field "
                        "(saw keys %s)" % (required, sorted(obj)))
        try:
            records.append(_to_connection(obj, mapping))
        except ValueError:
            skipped += 1
    return records, skipped


def parse_zeek(text):
    """Parse Zeek conn.log text (tab-separated, ``#fields`` header)."""
    fields = None
    separator = "\t"
    records, skipped = [], 0
    for line in text.splitlines():
        if line.startswith("#separator"):
            parts = line.split(None, 1)
            if len(parts) == 2:
                raw = parts[1].strip()
                separator = raw.encode("utf-8").decode(
                    "unicode_escape") if "\\x" in raw else raw
            continue
        if line.startswith("#fields"):
            fields = line.split(separator)[1:]
            if len(fields) == 1:
                fields = line.split()[1:]
            continue
        if line.startswith("#") or not line.strip():
            continue
        if fields is None:
            raise ParseError(
                "Zeek input has data before a #fields header")
        values = line.split(separator)
        if len(values) != len(fields):
            skipped += 1
            continue
        row = dict(zip(fields, values))
        mapping = _field_map(fields)
        try:
            records.append(_to_connection(row, mapping))
        except ValueError:
            skipped += 1
    if fields is None:
        raise ParseError("no Zeek #fields header found")
    return records, skipped


def detect_format(text):
    """Sniff the input format from its first meaningful lines.

    JSONL is recognised if any of the first few non-empty lines is
    a JSON object, so a single corrupt first line does not send the
    whole file down the CSV path.
    """
    seen = 0
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        seen += 1
        if stripped.startswith("#separator") or \
                stripped.startswith("#fields") or \
                stripped.startswith("#path"):
            return "zeek"
        if stripped.startswith("{"):
            return "jsonl"
        if seen >= 5:
            break
    if seen == 0:
        raise ParseError("input is empty")
    return "csv"


def parse(text, fmt="auto"):
    """Parse ``text`` in ``fmt`` (or auto-detected).

    Returns ``(records, skipped, format_used)`` with records sorted
    by timestamp.  Raises :class:`ParseError` when nothing usable
    can be extracted.
    """
    if fmt not in FORMATS:
        raise ParseError("unknown format: %s" % fmt)
    if not text or not text.strip():
        raise ParseError("input is empty")
    used = detect_format(text) if fmt == "auto" else fmt
    parser = {"csv": parse_csv, "jsonl": parse_jsonl,
              "zeek": parse_zeek}[used]
    records, skipped = parser(text)
    if not records:
        raise ParseError(
            "no usable connection records found (%d lines skipped); "
            "check the format and column names" % skipped)
    records.sort(key=lambda record: record.timestamp)
    return records, skipped, used
