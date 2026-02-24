# 🔍 Automated Log Analyzer & Report Generator

A Python CLI tool that ingests system and application log files, detects anomalies (error spikes, brute-force attempts, repeated failures), and generates structured reports in both **console** and **HTML** formats.

![Python](https://img.shields.io/badge/Python-3.8+-blue) ![License](https://img.shields.io/badge/License-MIT-green) ![Dependencies](https://img.shields.io/badge/Dependencies-None-brightgreen)

---

## ✨ Features

| Feature | Description |
|---|---|
| **Multi-Format Parsing** | Auto-detects ISO 8601, Apache CLF, Syslog, and other common timestamp formats |
| **Severity Classification** | Classifies lines as CRITICAL, ERROR, WARNING, INFO, or DEBUG via keyword analysis |
| **Error Spike Detection** | Sliding-window algorithm flags time intervals with statistically abnormal error rates |
| **Pattern Deduplication** | Groups similar error messages (normalizing IDs/numbers) to surface root causes |
| **IP Extraction** | Identifies and ranks source IP addresses from log entries |
| **Dual Output** | Color-coded terminal report + self-contained dark-theme HTML report |
| **Zero Dependencies** | Uses only the Python standard library — no `pip install` required |

## 🚀 Quick Start

```bash
git clone https://github.com/relativepath/log-analyzer.git
cd log-analyzer

# Analyze the included sample log
python log_analyzer.py sample_logs/application.log

# Generate an HTML report
python log_analyzer.py sample_logs/application.log --html report.html

# Customize: show top 20 errors, 60-second spike window
python log_analyzer.py myapp.log --top 20 --window 60
```

## 📁 Project Structure

```
log-analyzer/
├── log_analyzer.py              # Main application (parser, analyzer, reporters)
├── sample_logs/
│   └── application.log          # Realistic sample log with errors & anomalies
└── README.md                    # This file
```

## 🔧 CLI Options

| Option | Default | Description |
|---|---|---|
| `logfile` | *(required)* | Path to the log file to analyze |
| `--html FILE` | — | Generate an HTML report at the given path |
| `--top N` | 10 | Number of top items to display |
| `--window N` | 300 | Spike detection window in seconds |

## 📊 Sample Output

The console report includes:

- **Summary** — total lines, parse success rate, time range
- **Severity Distribution** — visual bar chart with percentages
- **Top Error Messages** — deduplicated and ranked by frequency
- **Error Spikes** — time windows with abnormal error density
- **Repeated Lines** — most frequently occurring log lines
- **Top Source IPs** — ranked by occurrence count

## 🎯 Extending for Production

- **Log Rotation Support** — Extend `parse_log_file()` to accept glob patterns (e.g., `*.log.*`)
- **JSON Output** — Add `--json` flag for pipeline integration
- **Database Storage** — Store results in SQLite for trend analysis over time
- **Email Alerts** — Add SMTP integration to send spike alerts automatically

## 📝 License

MIT License — see [LICENSE](LICENSE) for details.
