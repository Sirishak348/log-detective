# Log Detective

An intelligent log analysis tool that helps developers investigate application logs quickly and clearly.  Available as a **web dashboard** and a **command-line interface**.

---

## Features

- Parses structured log files containing `INFO`, `WARNING`, `ERROR`, and `CRITICAL` entries
- Counts entries per severity level with an ASCII bar chart (CLI) or interactive charts (dashboard)
- Lists every matching entry with its timestamp
- Detects repeated error messages and shows each one's frequency
- Identifies the most frequently recurring error
- **Detects incidents automatically** — spikes and consecutive failure clusters with severity, time range and occurrence count
- **Root Cause Investigation** — identifies confirmed observations, possible correlations and hypotheses from the log evidence, with practical debugging steps
- **Suspicious activity detection** — surfaces CRITICAL events, authentication failures and account lockouts
- **IP address tracking** — lists every unique IP address found in log messages
- **Entry timeline chart** — shows log activity per minute (dashboard)
- Filters displayed entries by severity level, by keyword, or both
- Exports the full analysis as a structured JSON file
- Exports the investigation findings as a separate JSON file
- Truncates messages longer than 120 characters so the report stays readable
- Handles missing files, empty files, blank-only files, all-malformed files, and UTF-8 BOM files without crashing
- Never modifies the original log file

---

## Project Structure

```
log-detective/
├── README.md
├── requirements.txt                     # Dashboard dependencies (pip install -r requirements.txt)
├── dashboard.py                         # Streamlit web dashboard entry point
├── main.py                              # CLI entry point and argument handling
├── log_detective/
│   ├── __init__.py
│   ├── analyzer.py                      # Parsing and analysis logic
│   ├── dashboard_engine.py              # Adapter between dashboard and analysis engine
│   ├── incident_detector.py             # Automatic incident detection
│   ├── investigator.py                  # Root cause investigation logic
│   ├── investigation_reporter.py        # Investigation terminal output
│   ├── investigation_exporter.py        # Investigation JSON export
│   ├── filters.py                       # Level and keyword filtering
│   ├── exporter.py                      # Analysis JSON export
│   └── reporter.py                      # Terminal report formatting
├── logs/
│   └── sample_app.log                   # Sample log with realistic scenarios
└── tests/
    ├── __init__.py
    ├── test_analyzer.py
    ├── test_dashboard_engine.py
    ├── test_incident_detector.py
    ├── test_investigator.py
    ├── test_filters.py
    ├── test_exporter.py
    └── test_reporter.py
```

---

## Requirements

- Python 3.8 or later
- **CLI only:** no third-party packages needed (standard library only)
- **Dashboard:** requires `streamlit`, `plotly`, and `pandas`

---

## Installation

```powershell
# Clone or download the project
cd C:\path\to\log-detective

# Install dashboard dependencies (skip if you only use the CLI)
pip install -r requirements.txt
```

---

## Running the Dashboard

```powershell
streamlit run dashboard.py
```

The dashboard opens in your browser.  Upload any `.log` or `.txt` file in the standard format to begin analysis.

### Dashboard tabs

| Tab | Contents |
|---|---|
| **Overview** | Metric cards, severity pie/bar charts, entry timeline, most frequent error, incident and suspicious-activity summary |
| **Error Analysis** | Filtered entry table, repeated error chart, CRITICAL events |
| **Suspicious Activity** | Authentication failures, account lockouts, IP address table |
| **Incidents & Investigation** | Detected incidents with entry details, confirmed observations, correlations, hypotheses, debugging steps |
| **Export** | Download `analysis.json` and `investigation.json` |

---

## CLI Usage

### Basic analysis

```powershell
# Analyse the included sample log
python main.py

# Analyse a different log file
python main.py path\to\your\file.log
```

### Filtering by severity level

```powershell
# Show only ERROR entries
python main.py --level ERROR

# Show ERROR and CRITICAL entries together
python main.py --level ERROR CRITICAL

# Show only CRITICAL entries (shorthand)
python main.py --critical-only

# Show only INFO entries
python main.py --level INFO
```

### Filtering by keyword

```powershell
# Show all entries whose message contains "timeout" (case-insensitive)
python main.py --keyword timeout

# Show all entries whose message contains "database"
python main.py --keyword database
```

### Combining filters

Filters stack: level narrows the entry set first, then keyword narrows it further.

```powershell
# ERROR entries that mention "login"
python main.py --level ERROR --keyword login

# CRITICAL entries that mention "database"
python main.py --critical-only --keyword database
```

### Exporting to JSON

```powershell
# Export the full analysis (includes incidents) to a JSON file
python main.py --export reports\analysis.json

# Export the root cause investigation as a separate JSON file
python main.py --investigate-export reports\investigation.json

# Combine both exports
python main.py --export reports\analysis.json --investigate-export reports\investigation.json
```

### Help

```powershell
python main.py --help
```

---

## Root Cause Investigation

The investigation section appears automatically in every report.  No flags or configuration are needed.

The investigator runs four passes over the log:

1. **Confirmed observations** — directly observable facts: "5 occurrences of X between T1 and T2." These come from detected incidents and need no inference.

2. **Possible correlations** — pairs of entries where the first plausibly caused the second, based on known dependency patterns:

   | Trigger | Consequence | Relationship |
   |---|---|---|
   | DB connection failure | API timeout | Database failure → downstream API degradation |
   | Memory pressure | Timeout / crash | Resource exhaustion → service slowdown |
   | Repeated auth failure | Account lock | Brute-force → lockout |
   | Disk / permission error | Write failure | Storage pressure → write failures |
   | CPU saturation | Request timeout | Thread exhaustion → response degradation |
   | TLS / certificate error | Connection failure | Certificate issue → handshake failures |
   | Cache flush | DB load increase | Cache miss → database pressure |

3. **Hypotheses** — error messages recurring 3+ times across distinct timestamps, suggesting a systemic root cause.  Always phrased with hedging language ("investigate whether", "may indicate") — never asserted as fact.

4. **Debugging steps** — practical next actions matched to the detected patterns.

### Safety properties

- No finding is emitted without at least one evidence entry (timestamp + message).
- Hypothesis text never asserts a cause — it always flags uncertainty explicitly.
- Message text in evidence is truncated to 120 characters.
- The original log file is never modified.
- When there are no errors in the log, the section prints "No investigation findings." cleanly.

---

## Incident Detection

Log Detective automatically analyses every run for two types of incident.

### Error Spike

A burst of 3 or more ERROR/CRITICAL entries within a 60-second window.

### Consecutive Failures

The same error message recurring at least twice, with no more than 90 seconds between each pair.

### Sample terminal output

```
----------------------------------------------------------------
  Detected Incidents
----------------------------------------------------------------
  4 incidents detected.

  [INCIDENT #1]  Error Spike  |  Severity: CRITICAL
  --------------------------------------------------------
  First seen: 2024-01-15 08:03:25
  Last seen : 2024-01-15 08:04:15
  Count     : 7 occurrence(s)
  Message   : Database connection lost: timeout after 30s
```

---

## Log file format

Each line must follow this format:

```
YYYY-MM-DD HH:MM:SS LEVEL Message
```

Supported levels: `INFO`, `WARNING`, `ERROR`, `CRITICAL`

Lines that do not match this format are skipped and counted in the report.

---

## Running the tests

```powershell
python -m pytest tests/ -v
```

Expected output: `300 passed`.

| Test file | What it covers |
|---|---|
| `test_analyzer.py` | File reading, BOM handling, parsing, severity counting, large files, Unicode, end-to-end integration |
| `test_dashboard_engine.py` | analyse_uploaded, apply_filters, JSON builders, IP extraction, suspicious activity, large content, edge cases |
| `test_incident_detector.py` | Spike detection, consecutive failures, deduplication, invalid timestamps, metadata |
| `test_investigator.py` | Confirmed observations, causal correlations, hypotheses, debugging steps, evidence safety, input immutability, terminal output, JSON export |
| `test_filters.py` | Level and keyword filtering, combined chaining, edge cases |
| `test_exporter.py` | JSON structure, field values, error cases, file output |
| `test_reporter.py` | Terminal output for all report states, truncation, bar chart, grammar |

---

## Security and privacy

- The original uploaded file is never written to disk or modified.
- All message text in JSON reports is truncated to 120 characters.
- No passwords, tokens, or secrets are introduced by the tool.
- Sensitive values that already appear in the log are truncated but not actively redacted — this is by design for a development tool.

---

## How it works

1. `main.py` parses CLI arguments, validates the path, then calls `analyzer.analyse()`.
2. `analyzer.py` reads the file (stripping UTF-8 BOM if present), parses each line with a regex, builds counts and frequency tables, calls `detect_incidents()`, then calls `investigate()`.
3. `incident_detector.py` runs a sliding-window spike detector and a gap-based consecutive-failure detector, deduplicates results, and returns sorted incident dicts.
4. `investigator.py` runs four passes (confirmed observations, causal correlations, hypotheses, debugging steps) and returns a structured investigation report.
5. `filters.py` applies level and keyword filters to the parsed entry list.  Severity counts are never altered.
6. `reporter.py` prints the full terminal report, including incidents and the investigation section.
7. `exporter.py` serialises the analysis to JSON.  `investigation_exporter.py` serialises the investigation to a separate JSON file.
8. `dashboard_engine.py` adapts all of the above to work with in-memory text from Streamlit's file uploader.  No temp files are created.
9. `dashboard.py` renders the Streamlit UI, calling `dashboard_engine` for all analysis.
