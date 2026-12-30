"""beaconhunt command line interface.

``beaconhunt analyze conn.log`` scores every (src, dst, port) flow
for C2 beaconing periodicity; ``beaconhunt gen`` writes labelled
synthetic datasets to calibrate against.  Analyse only logs from
networks you own or administer.
"""

import argparse
import json
import sys

from . import __version__
from .analyze import DEFAULT_MIN_EVENTS, analyze
from .generate import KINDS, RENDERERS, generate
from .parsers import FORMATS, ParseError, parse
from .report import render_text, result_to_dict


def _bounded_int(low, high, name):
    def parse_value(value):
        try:
            number = int(value)
        except ValueError:
            raise argparse.ArgumentTypeError(
                "%s must be an integer" % name)
        if not low <= number <= high:
            raise argparse.ArgumentTypeError(
                "%s must be between %d and %d" % (name, low, high))
        return number
    return parse_value


def _bounded_float(low, high, name):
    def parse_value(value):
        try:
            number = float(value)
        except ValueError:
            raise argparse.ArgumentTypeError(
                "%s must be a number" % name)
        if not low <= number <= high:
            raise argparse.ArgumentTypeError(
                "%s must be between %s and %s" % (name, low, high))
        return number
    return parse_value


def build_parser():
    parser = argparse.ArgumentParser(
        prog="beaconhunt",
        description="C2 beaconing detection via statistical analysis "
        "of connection timing: inter-arrival regularity, phase "
        "coherence, jitter estimation and payload-size regularity. "
        "Analyse only logs from networks you own or administer.",
        epilog="examples:\n"
        "  beaconhunt gen --out dataset.csv --labels labels.json\n"
        "  beaconhunt analyze dataset.csv\n"
        "  beaconhunt analyze conn.log --min-score 55 --json\n"
        "  cat connections.jsonl | beaconhunt analyze - --fail-on 75\n"
        "  beaconhunt gen --kind jittered --format zeek | "
        "beaconhunt analyze -",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--version", action="version",
                        version="beaconhunt %s" % __version__)
    sub = parser.add_subparsers(dest="command")

    analyze_parser = sub.add_parser(
        "analyze",
        help="score connection flows for beaconing periodicity",
        description="Parse a connection log (CSV, JSON lines or "
        "Zeek conn.log), group flows by (src, dst, port) and score "
        "each flow 0-100 for beaconing likelihood with per-flow "
        "evidence.",
        epilog="examples:\n"
        "  beaconhunt analyze conn.log\n"
        "  beaconhunt analyze flows.csv --min-events 12 --top 10\n"
        "  beaconhunt analyze - --json < flows.jsonl",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    analyze_parser.add_argument(
        "file", nargs="?", default="-", metavar="FILE",
        help="connection log to analyse, or - for stdin "
        "(default: stdin)")
    analyze_parser.add_argument(
        "--format", choices=FORMATS, default="auto",
        help="input format (default: auto-detect)")
    analyze_parser.add_argument(
        "--min-events", type=_bounded_int(3, 100000, "min-events"),
        default=DEFAULT_MIN_EVENTS,
        help="minimum connections per flow to score, 3-100000 "
        "(default: %d)" % DEFAULT_MIN_EVENTS)
    analyze_parser.add_argument(
        "--min-score", type=_bounded_float(0, 100, "min-score"),
        default=0.0,
        help="only report flows scoring at least this (default: 0)")
    analyze_parser.add_argument(
        "--top", type=_bounded_int(1, 100000, "top"), default=None,
        help="only report the N highest-scoring flows")
    analyze_parser.add_argument(
        "--fail-on", type=_bounded_float(0, 100, "fail-on"),
        default=None, metavar="SCORE",
        help="exit 1 if any flow scores at least SCORE "
        "(for scripts/CI)")
    analyze_parser.add_argument(
        "--json", action="store_true",
        help="print the report as JSON")

    gen_parser = sub.add_parser(
        "gen",
        help="generate a labelled synthetic dataset",
        description="Generate deterministic synthetic connection "
        "logs with known ground truth: clean browsing, fixed and "
        "jittered beacons, and the benign periodic false positives "
        "(NTP, update checks) in the mixed set.",
        epilog="examples:\n"
        "  beaconhunt gen --out dataset.csv --labels labels.json\n"
        "  beaconhunt gen --kind jittered --seed 7 --hours 12\n"
        "  beaconhunt gen --format zeek | beaconhunt analyze -",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    gen_parser.add_argument(
        "--kind", choices=KINDS, default="mixed",
        help="dataset kind (default: mixed)")
    gen_parser.add_argument(
        "--seed", type=int, default=42,
        help="random seed; same seed, same dataset (default: 42)")
    gen_parser.add_argument(
        "--hours", type=_bounded_float(0.1, 720, "hours"),
        default=6.0,
        help="capture length in hours, 0.1-720 (default: 6)")
    gen_parser.add_argument(
        "--format", choices=tuple(RENDERERS), default="csv",
        help="output format (default: csv)")
    gen_parser.add_argument(
        "--json", action="store_true",
        help="shortcut for --format jsonl")
    gen_parser.add_argument(
        "--out", metavar="FILE",
        help="write the dataset to FILE instead of stdout")
    gen_parser.add_argument(
        "--labels", metavar="FILE",
        help="also write ground-truth flow labels as JSON to FILE")
    return parser


def _read_input(path):
    if path == "-":
        return sys.stdin.read()
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        return handle.read()


def _run_analyze(args):
    try:
        text = _read_input(args.file)
    except OSError as error:
        print("beaconhunt: cannot read %s: %s"
              % (args.file, error.strerror or error), file=sys.stderr)
        return 1
    try:
        records, skipped, used_format = parse(text, args.format)
    except ParseError as error:
        print("beaconhunt: %s" % error, file=sys.stderr)
        return 1

    results, flows_skipped = analyze(records,
                                     min_events=args.min_events)
    highest = results[0]["score"] if results else 0.0
    shown = [item for item in results
             if item["score"] >= args.min_score]
    if args.top is not None:
        shown = shown[:args.top]
    meta = {
        "records": len(records),
        "skipped_lines": skipped,
        "format": used_format,
        "min_events": args.min_events,
        "flows_skipped": flows_skipped,
        "flows_scored": len(results),
        "flows_shown": len(shown),
    }
    if args.json:
        print(json.dumps(result_to_dict(shown, meta), indent=2,
                         sort_keys=True))
    else:
        sys.stdout.write(render_text(shown, meta))
    if args.fail_on is not None and highest >= args.fail_on:
        return 1
    return 0


def _run_gen(args):
    fmt = "jsonl" if args.json else args.format
    records, labels = generate(kind=args.kind, seed=args.seed,
                                hours=args.hours)
    text = RENDERERS[fmt](records)
    try:
        if args.out:
            with open(args.out, "w", encoding="utf-8") as handle:
                handle.write(text)
        else:
            sys.stdout.write(text)
        if args.labels:
            with open(args.labels, "w", encoding="utf-8") as handle:
                json.dump(labels, handle, indent=2)
                handle.write("\n")
    except OSError as error:
        print("beaconhunt: cannot write output: %s"
              % (error.strerror or error), file=sys.stderr)
        return 1
    print("beaconhunt: generated %d records (%s, seed %d, %s hours)"
          % (len(records), args.kind, args.seed, args.hours),
          file=sys.stderr)
    return 0


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "analyze":
        return _run_analyze(args)
    if args.command == "gen":
        return _run_gen(args)
    parser.print_help(sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
