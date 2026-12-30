"""Text and JSON rendering of beaconing analysis results."""

from datetime import datetime, timezone

from .analyze import _human_duration


def _iso(epoch):
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime(
        "%Y-%m-%d %H:%M:%S UTC")


def result_to_dict(results, meta):
    return {"meta": meta, "flows": results}


def render_text(results, meta):
    lines = []
    lines.append("beaconhunt report")
    lines.append("=================")
    lines.append("")
    lines.append("records analysed : %d (%d malformed lines skipped, "
                 "format: %s)"
                 % (meta["records"], meta["skipped_lines"],
                    meta["format"]))
    lines.append("flows scored     : %d (%d below the %d-connection "
                 "minimum), %d shown"
                 % (meta["flows_scored"], meta["flows_skipped"],
                    meta["min_events"], len(results)))
    lines.append("")
    if not results:
        lines.append("No flow had enough connections to score. "
                     "Lower --min-events or supply a longer capture.")
        return "\n".join(lines) + "\n"

    header = ("%-6s %-15s %-17s %-6s %-6s %-10s %-7s %s"
              % ("score", "src", "dst", "port", "conns",
                 "median", "CV", "verdict"))
    lines.append(header)
    lines.append("-" * len(header))
    for item in results:
        lines.append("%-6.1f %-15s %-17s %-6d %-6d %-10s %-7.3f %s"
                     % (item["score"], item["src"][:15],
                        item["dst"][:17], item["port"],
                        item["connections"],
                        _human_duration(
                            item["median_interval_seconds"]),
                        item["interval_cv"], item["verdict"]))
    lines.append("")

    for item in results:
        lines.append("%s -> %s:%d  score %.1f/100  (%s)"
                     % (item["src"], item["dst"], item["port"],
                        item["score"], item["verdict"]))
        lines.append("  first %s   last %s   span %s"
                     % (_iso(item["first_seen"]),
                        _iso(item["last_seen"]),
                        _human_duration(item["span_seconds"])))
        components = item["components"]
        lines.append(
            "  components: regularity %.1f/30, coherence %.1f/25, "
            "robustness %.1f/15, payload %.1f/15, "
            "persistence %.1f/15"
            % (components["regularity"], components["coherence"],
               components["robustness"], components["payload"],
               components["persistence"]))
        for note in item["evidence"]:
            lines.append("  - %s" % note)
        lines.append("")

    lines.append("Scores are triage evidence, not proof of compromise. "
                 "Known periodic")
    lines.append("services (NTP, DNS, update checks, telemetry) "
                 "score high by design;")
    lines.append("verify the destination and process before acting.")
    return "\n".join(lines) + "\n"
