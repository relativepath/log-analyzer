#!/usr/bin/env python3
"""
═══════════════════════════════════════════════════════════════════
 Automated Log Analyzer & Report Generator
═══════════════════════════════════════════════════════════════════

 A command-line tool that ingests system or application log files,
 detects anomalies (error spikes, repeated failures, unusual
 patterns), and generates structured reports in both console and
 HTML formats.

 Author:  relativepath
 License: MIT
 Python:  3.8+  (standard library only — no pip installs required)

 Usage:
     python log_analyzer.py <logfile>
     python log_analyzer.py sample_logs/application.log --html report.html
     python log_analyzer.py access.log --top 20 --window 60
═══════════════════════════════════════════════════════════════════
"""

import argparse
import re
import os
import sys
import statistics
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path

# ─────────────────────────────────────────────────────────────
#  Constants
# ─────────────────────────────────────────────────────────────

# Common log timestamp formats that the parser will attempt
TIMESTAMP_FORMATS = [
    "%Y-%m-%d %H:%M:%S",           # 2025-12-14 03:18:13
    "%Y-%m-%dT%H:%M:%S",           # 2025-12-14T03:18:13
    "%d/%b/%Y:%H:%M:%S",           # 14/Dec/2025:03:18:13
    "%b %d %H:%M:%S",              # Dec 14 03:18:13
    "%Y/%m/%d %H:%M:%S",           # 2025/12/14 03:18:13
    "%m/%d/%Y %H:%M:%S",           # 12/14/2025 03:18:13
]

# Regex to extract a timestamp from the beginning of a log line
TIMESTAMP_REGEX = re.compile(
    r"(\d{4}[-/]\d{2}[-/]\d{2}[T ]\d{2}:\d{2}:\d{2})"      # ISO-ish
    r"|(\d{2}/\w{3}/\d{4}:\d{2}:\d{2}:\d{2})"               # Apache CLF
    r"|(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"               # Syslog
)

# Log severity keywords (case-insensitive matching)
SEVERITY_KEYWORDS = {
    "CRITICAL": ["critical", "fatal", "emergency", "emerg"],
    "ERROR":    ["error", "err", "fail", "failed", "failure", "exception"],
    "WARNING":  ["warning", "warn", "caution"],
    "INFO":     ["info", "notice", "information"],
    "DEBUG":    ["debug", "trace", "verbose"],
}

# ANSI color codes for terminal output
COLORS = {
    "RESET":    "\033[0m",
    "BOLD":     "\033[1m",
    "RED":      "\033[91m",
    "YELLOW":   "\033[93m",
    "GREEN":    "\033[92m",
    "CYAN":     "\033[96m",
    "GRAY":     "\033[90m",
    "MAGENTA":  "\033[95m",
}


# ─────────────────────────────────────────────────────────────
#  Data Structures
# ─────────────────────────────────────────────────────────────

class LogEntry:
    """Represents a single parsed log line."""

    __slots__ = ("line_number", "timestamp", "severity", "message", "raw")

    def __init__(self, line_number: int, timestamp, severity: str, message: str, raw: str):
        self.line_number = line_number
        self.timestamp = timestamp
        self.severity = severity
        self.message = message
        self.raw = raw


class AnalysisResult:
    """Container for all analysis outputs."""

    def __init__(self):
        self.total_lines: int = 0
        self.parsed_lines: int = 0
        self.skipped_lines: int = 0
        self.severity_counts: Counter = Counter()
        self.hourly_distribution: Counter = Counter()
        self.top_error_messages: list = []
        self.error_spike_windows: list = []
        self.repeated_patterns: list = []
        self.time_range: tuple = (None, None)
        self.source_ip_counts: Counter = Counter()
        self.file_path: str = ""
        self.file_size_bytes: int = 0


# ─────────────────────────────────────────────────────────────
#  Parsing
# ─────────────────────────────────────────────────────────────

def parse_timestamp(text: str):
    """
    Attempts to parse a timestamp string using multiple known
    formats. Returns a datetime object or None.
    """
    for fmt in TIMESTAMP_FORMATS:
        try:
            dt = datetime.strptime(text.strip(), fmt)
            # Syslog format lacks year — assume current year
            if dt.year == 1900:
                dt = dt.replace(year=datetime.now().year)
            return dt
        except ValueError:
            continue
    return None


def classify_severity(line: str) -> str:
    """
    Determines the severity level of a log line by scanning for
    known keywords. Returns the highest-priority match.
    """
    lower = line.lower()
    for severity, keywords in SEVERITY_KEYWORDS.items():
        for kw in keywords:
            # Match whole-word boundaries to avoid false positives
            if re.search(rf"\b{re.escape(kw)}\b", lower):
                return severity
    return "INFO"


def extract_ip_addresses(line: str) -> list:
    """Extracts all IPv4 addresses from a log line."""
    return re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", line)


def parse_log_file(filepath: str) -> list:
    """
    Reads a log file line-by-line, parses timestamps and severity
    levels, and returns a list of LogEntry objects.
    """
    entries = []
    with open(filepath, "r", encoding="utf-8", errors="replace") as f:
        for line_num, raw_line in enumerate(f, start=1):
            raw_line = raw_line.rstrip("\n\r")
            if not raw_line.strip():
                continue

            # Extract timestamp
            ts_match = TIMESTAMP_REGEX.search(raw_line)
            timestamp = None
            if ts_match:
                ts_text = next(g for g in ts_match.groups() if g is not None)
                timestamp = parse_timestamp(ts_text)

            # Classify severity
            severity = classify_severity(raw_line)

            # Extract message (everything after the severity keyword)
            message = raw_line
            for keywords in SEVERITY_KEYWORDS.values():
                for kw in keywords:
                    pattern = re.compile(rf"\b{re.escape(kw)}\b\s*[:\-]?\s*", re.IGNORECASE)
                    match = pattern.search(raw_line)
                    if match:
                        message = raw_line[match.end():].strip() or raw_line
                        break

            entries.append(LogEntry(line_num, timestamp, severity, message, raw_line))

    return entries


# ─────────────────────────────────────────────────────────────
#  Analysis Engine
# ─────────────────────────────────────────────────────────────

def analyze_entries(entries: list, top_n: int = 10, spike_window_sec: int = 300) -> AnalysisResult:
    """
    Performs a comprehensive analysis on parsed log entries:
      - Severity distribution
      - Hourly distribution
      - Top error messages (deduplicated)
      - Error spike detection (sliding window)
      - Repeated pattern identification
      - Source IP extraction
    """
    result = AnalysisResult()
    result.total_lines = len(entries)
    result.parsed_lines = sum(1 for e in entries if e.timestamp)
    result.skipped_lines = result.total_lines - result.parsed_lines

    # ── Severity counts ──
    for e in entries:
        result.severity_counts[e.severity] += 1

    # ── Time range ──
    timestamped = [e for e in entries if e.timestamp]
    if timestamped:
        timestamps = [e.timestamp for e in timestamped]
        result.time_range = (min(timestamps), max(timestamps))

    # ── Hourly distribution ──
    for e in timestamped:
        result.hourly_distribution[e.timestamp.strftime("%Y-%m-%d %H:00")] += 1

    # ── Top error messages (normalized & deduplicated) ──
    error_messages = []
    for e in entries:
        if e.severity in ("ERROR", "CRITICAL"):
            # Normalize by removing numbers, IDs, and variable parts
            normalized = re.sub(r"\b\d+\b", "<N>", e.message)
            normalized = re.sub(r"\b[0-9a-f]{8,}\b", "<ID>", normalized, flags=re.IGNORECASE)
            normalized = re.sub(r"\s+", " ", normalized).strip()
            error_messages.append(normalized)

    error_counter = Counter(error_messages)
    result.top_error_messages = error_counter.most_common(top_n)

    # ── Error spike detection ──
    error_entries = [e for e in timestamped if e.severity in ("ERROR", "CRITICAL")]
    if len(error_entries) >= 3:
        result.error_spike_windows = detect_spikes(error_entries, spike_window_sec)

    # ── Repeated patterns ──
    line_counter = Counter(e.raw.strip() for e in entries)
    result.repeated_patterns = [
        (line, count) for line, count in line_counter.most_common(top_n) if count > 1
    ]

    # ── Source IP extraction ──
    for e in entries:
        for ip in extract_ip_addresses(e.raw):
            result.source_ip_counts[ip] += 1

    return result


def detect_spikes(error_entries: list, window_sec: int) -> list:
    """
    Uses a sliding window to find time intervals with unusually
    high error density. A spike is flagged when the error count
    in a window exceeds mean + 2×std_dev.
    """
    if not error_entries:
        return []

    window = timedelta(seconds=window_sec)
    window_counts = []
    start_idx = 0

    for i, entry in enumerate(error_entries):
        while error_entries[start_idx].timestamp < entry.timestamp - window:
            start_idx += 1
        window_counts.append((entry.timestamp, i - start_idx + 1))

    if len(window_counts) < 2:
        return []

    counts = [wc[1] for wc in window_counts]
    mean = statistics.mean(counts)
    stdev = statistics.stdev(counts) if len(counts) > 1 else 0
    threshold = mean + 2 * stdev

    spikes = []
    for ts, count in window_counts:
        if count > threshold and count >= 3:
            spikes.append({
                "time": ts.strftime("%Y-%m-%d %H:%M:%S"),
                "count": count,
                "window_sec": window_sec,
                "threshold": round(threshold, 1)
            })

    # Deduplicate spikes that are close together
    deduplicated = []
    for spike in spikes:
        if not deduplicated or spike["time"] != deduplicated[-1]["time"]:
            deduplicated.append(spike)

    return deduplicated[:10]


# ─────────────────────────────────────────────────────────────
#  Console Report Renderer
# ─────────────────────────────────────────────────────────────

def render_console_report(result: AnalysisResult):
    """Prints a formatted analysis report to the terminal."""
    c = COLORS
    divider = f"{c['GRAY']}{'─' * 64}{c['RESET']}"

    print(f"\n{c['BOLD']}{c['CYAN']}╔══════════════════════════════════════════════════════════════╗{c['RESET']}")
    print(f"{c['BOLD']}{c['CYAN']}║            📋 LOG ANALYSIS REPORT                           ║{c['RESET']}")
    print(f"{c['BOLD']}{c['CYAN']}╚══════════════════════════════════════════════════════════════╝{c['RESET']}\n")

    # File info
    print(f"{c['BOLD']}  File:{c['RESET']}   {result.file_path}")
    print(f"{c['BOLD']}  Size:{c['RESET']}   {result.file_size_bytes:,} bytes")
    if result.time_range[0]:
        print(f"{c['BOLD']}  Range:{c['RESET']}  {result.time_range[0]} → {result.time_range[1]}")
    print(divider)

    # Summary
    print(f"\n{c['BOLD']}  📊 SUMMARY{c['RESET']}")
    print(f"  Total lines:   {result.total_lines:>8,}")
    print(f"  Parsed (w/ts): {result.parsed_lines:>8,}")
    print(f"  Skipped:       {result.skipped_lines:>8,}")
    print(divider)

    # Severity breakdown
    print(f"\n{c['BOLD']}  🔍 SEVERITY DISTRIBUTION{c['RESET']}")
    severity_colors = {
        "CRITICAL": c["RED"], "ERROR": c["RED"],
        "WARNING": c["YELLOW"], "INFO": c["GREEN"], "DEBUG": c["GRAY"]
    }
    for severity in ["CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG"]:
        count = result.severity_counts.get(severity, 0)
        pct = (count / result.total_lines * 100) if result.total_lines else 0
        bar_len = int(pct / 2)
        color = severity_colors.get(severity, c["RESET"])
        bar = f"{color}{'█' * bar_len}{'░' * (50 - bar_len)}{c['RESET']}"
        print(f"  {severity:<10} {count:>6,}  ({pct:5.1f}%)  {bar}")
    print(divider)

    # Top error messages
    if result.top_error_messages:
        print(f"\n{c['BOLD']}  🔴 TOP ERROR MESSAGES{c['RESET']}")
        for i, (msg, count) in enumerate(result.top_error_messages, 1):
            truncated = (msg[:70] + "...") if len(msg) > 70 else msg
            print(f"  {i:>3}. [{count:>4}×]  {truncated}")
        print(divider)

    # Error spikes
    if result.error_spike_windows:
        print(f"\n{c['BOLD']}{c['RED']}  ⚠  ERROR SPIKES DETECTED{c['RESET']}")
        for spike in result.error_spike_windows:
            print(f"  • {spike['time']}  —  {spike['count']} errors "
                  f"in {spike['window_sec']}s window (threshold: {spike['threshold']})")
        print(divider)

    # Repeated lines
    if result.repeated_patterns:
        print(f"\n{c['BOLD']}  🔁 REPEATED LINES{c['RESET']}")
        for line, count in result.repeated_patterns[:5]:
            truncated = (line[:70] + "...") if len(line) > 70 else line
            print(f"  [{count:>4}×]  {truncated}")
        print(divider)

    # Source IPs
    if result.source_ip_counts:
        print(f"\n{c['BOLD']}  🌐 TOP SOURCE IPs{c['RESET']}")
        for ip, count in result.source_ip_counts.most_common(10):
            print(f"  {ip:<18}  {count:>6,} occurrences")
        print(divider)

    print(f"\n{c['GREEN']}  ✅ Analysis complete.{c['RESET']}\n")


# ─────────────────────────────────────────────────────────────
#  HTML Report Renderer
# ─────────────────────────────────────────────────────────────

def render_html_report(result: AnalysisResult, output_path: str):
    """
    Generates a self-contained HTML report file with styled
    tables, charts (pure CSS bar charts), and severity badges.
    """
    severity_styles = {
        "CRITICAL": "background:#dc2626;color:#fff",
        "ERROR": "background:#ef4444;color:#fff",
        "WARNING": "background:#f59e0b;color:#000",
        "INFO": "background:#3b82f6;color:#fff",
        "DEBUG": "background:#6b7280;color:#fff",
    }

    # Build severity rows
    severity_rows = ""
    for sev in ["CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG"]:
        count = result.severity_counts.get(sev, 0)
        pct = (count / result.total_lines * 100) if result.total_lines else 0
        style = severity_styles.get(sev, "")
        severity_rows += f"""
        <tr>
            <td><span class="badge" style="{style}">{sev}</span></td>
            <td>{count:,}</td>
            <td>
                <div class="bar-bg"><div class="bar-fill" style="width:{pct}%;{style}"></div></div>
                {pct:.1f}%
            </td>
        </tr>"""

    # Build error message rows
    error_rows = ""
    for msg, count in result.top_error_messages:
        escaped = msg.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        error_rows += f"<tr><td>{count}</td><td>{escaped}</td></tr>\n"

    # Build spike rows
    spike_rows = ""
    for spike in result.error_spike_windows:
        spike_rows += (f"<tr><td>{spike['time']}</td><td>{spike['count']}</td>"
                       f"<td>{spike['window_sec']}s</td><td>{spike['threshold']}</td></tr>\n")

    # Build IP rows
    ip_rows = ""
    for ip, count in result.source_ip_counts.most_common(15):
        ip_rows += f"<tr><td>{ip}</td><td>{count:,}</td></tr>\n"

    time_range_str = ""
    if result.time_range[0]:
        time_range_str = f"{result.time_range[0]} → {result.time_range[1]}"

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Log Analysis Report</title>
<style>
  :root {{ --bg:#0f1117; --card:#1c1f2e; --border:#2a2e45; --text:#e4e6f0; --muted:#8a8ea8; }}
  * {{ box-sizing:border-box; margin:0; padding:0; }}
  body {{ font-family:'Segoe UI',system-ui,sans-serif; background:var(--bg); color:var(--text); padding:40px; }}
  .container {{ max-width:960px; margin:0 auto; }}
  h1 {{ font-size:1.6rem; margin-bottom:8px; }}
  h2 {{ font-size:1.1rem; margin:24px 0 12px; color:var(--muted); text-transform:uppercase; letter-spacing:1px; }}
  .meta {{ color:var(--muted); font-size:0.85rem; margin-bottom:24px; }}
  .card {{ background:var(--card); border:1px solid var(--border); border-radius:12px; padding:20px; margin-bottom:20px; }}
  table {{ width:100%; border-collapse:collapse; }}
  th,td {{ text-align:left; padding:10px 14px; border-bottom:1px solid var(--border); font-size:0.85rem; }}
  th {{ color:var(--muted); text-transform:uppercase; font-size:0.75rem; letter-spacing:0.5px; }}
  .badge {{ padding:3px 10px; border-radius:10px; font-size:0.75rem; font-weight:600; }}
  .bar-bg {{ display:inline-block; width:120px; height:8px; background:rgba(255,255,255,0.06); border-radius:4px; margin-right:8px; vertical-align:middle; }}
  .bar-fill {{ height:100%; border-radius:4px; }}
  .summary-grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(180px,1fr)); gap:16px; margin-bottom:24px; }}
  .summary-item {{ background:var(--card); border:1px solid var(--border); border-radius:10px; padding:18px; text-align:center; }}
  .summary-item .value {{ font-size:1.8rem; font-weight:700; }}
  .summary-item .label {{ font-size:0.75rem; color:var(--muted); margin-top:4px; text-transform:uppercase; }}
</style>
</head>
<body>
<div class="container">
  <h1>📋 Log Analysis Report</h1>
  <p class="meta">Generated {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} &nbsp;|&nbsp; {result.file_path} &nbsp;|&nbsp; {result.file_size_bytes:,} bytes</p>
  {"<p class='meta'>Time range: " + time_range_str + "</p>" if time_range_str else ""}

  <div class="summary-grid">
    <div class="summary-item"><div class="value">{result.total_lines:,}</div><div class="label">Total Lines</div></div>
    <div class="summary-item"><div class="value">{result.severity_counts.get('ERROR',0) + result.severity_counts.get('CRITICAL',0):,}</div><div class="label">Errors + Critical</div></div>
    <div class="summary-item"><div class="value">{result.severity_counts.get('WARNING',0):,}</div><div class="label">Warnings</div></div>
    <div class="summary-item"><div class="value">{len(result.error_spike_windows)}</div><div class="label">Error Spikes</div></div>
  </div>

  <h2>Severity Distribution</h2>
  <div class="card">
    <table>{severity_rows}</table>
  </div>

  {"<h2>Top Error Messages</h2><div class='card'><table><tr><th>Count</th><th>Message</th></tr>" + error_rows + "</table></div>" if error_rows else ""}

  {"<h2>⚠ Error Spikes</h2><div class='card'><table><tr><th>Time</th><th>Errors</th><th>Window</th><th>Threshold</th></tr>" + spike_rows + "</table></div>" if spike_rows else ""}

  {"<h2>Top Source IPs</h2><div class='card'><table><tr><th>IP Address</th><th>Occurrences</th></tr>" + ip_rows + "</table></div>" if ip_rows else ""}
</div>
</body>
</html>"""

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html)

    print(f"  📄 HTML report saved to: {output_path}")


# ─────────────────────────────────────────────────────────────
#  CLI Entry Point
# ─────────────────────────────────────────────────────────────

def main():
    # Ensure UTF-8 output on Windows (cp1252 can't render emoji/Unicode)
    if sys.stdout.encoding and sys.stdout.encoding.lower() != 'utf-8':
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')

    parser = argparse.ArgumentParser(
        prog="log_analyzer",
        description="Automated Log Analyzer — parses log files, detects anomalies, "
                    "and generates reports.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""Examples:
  python log_analyzer.py server.log
  python log_analyzer.py /var/log/syslog --html report.html
  python log_analyzer.py app.log --top 20 --window 60
        """
    )
    parser.add_argument("logfile", help="Path to the log file to analyze")
    parser.add_argument("--html", metavar="FILE", help="Generate an HTML report at the given path")
    parser.add_argument("--top", type=int, default=10, help="Number of top items to show (default: 10)")
    parser.add_argument("--window", type=int, default=300,
                        help="Spike detection window in seconds (default: 300)")

    args = parser.parse_args()

    # Validate input file
    if not os.path.isfile(args.logfile):
        print(f"Error: File not found — {args.logfile}", file=sys.stderr)
        sys.exit(1)

    # Parse
    print(f"\n  🔍 Parsing {args.logfile} ...")
    entries = parse_log_file(args.logfile)
    if not entries:
        print("  ⚠  No log entries found in the file.", file=sys.stderr)
        sys.exit(1)

    # Analyze
    print(f"  ⚙  Analyzing {len(entries):,} entries ...")
    result = analyze_entries(entries, top_n=args.top, spike_window_sec=args.window)
    result.file_path = args.logfile
    result.file_size_bytes = os.path.getsize(args.logfile)

    # Output
    render_console_report(result)

    if args.html:
        render_html_report(result, args.html)


if __name__ == "__main__":
    main()
