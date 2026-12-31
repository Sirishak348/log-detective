"""
main.py
-------
Entry point for Log Detective.

Usage examples
--------------
  python main.py
  python main.py logs/sample_app.log
  python main.py --level ERROR CRITICAL
  python main.py --critical-only
  python main.py --keyword "timeout"
  python main.py --level ERROR --keyword "database" --export report.json
"""

import argparse
import os
import sys

from log_detective import analyzer, reporter
from log_detective.filters import filter_by_level, filter_by_keyword
from log_detective.exporter import export_json
from log_detective.investigation_exporter import export_investigation_json

DEFAULT_LOG_PATH = os.path.join("logs", "sample_app.log")
VALID_LEVELS = ["INFO", "WARNING", "ERROR", "CRITICAL"]


def build_parser():
    """
    Build and return the argument parser.
    Keeping this in its own function makes it easy to test argument
    validation independently of the rest of main().
    """
    parser = argparse.ArgumentParser(
        prog="log-detective",
        description="Analyse application log files and produce a summary report.",
        formatter_class=argparse.RawTextHelpFormatter,
    )

    parser.add_argument(
        "logfile",
        nargs="?",
        default=DEFAULT_LOG_PATH,
        help=(
            "Path to the log file to analyse.\n"
            f"Defaults to '{DEFAULT_LOG_PATH}' if not supplied."
        ),
    )

    parser.add_argument(
        "--level",
        nargs="+",
        metavar="LEVEL",
        choices=VALID_LEVELS,
        help=(
            "Show only entries at the specified severity level(s).\n"
            "Accepted values: INFO  WARNING  ERROR  CRITICAL\n"
            "Example: --level ERROR CRITICAL"
        ),
    )

    parser.add_argument(
        "--critical-only",
        action="store_true",
        help="Shorthand for --level CRITICAL. Shows only CRITICAL entries.",
    )

    parser.add_argument(
        "--keyword",
        metavar="WORD",
        help=(
            "Show only entries whose message contains WORD.\n"
            "The match is case-insensitive.\n"
            "Example: --keyword timeout"
        ),
    )

    parser.add_argument(
        "--export",
        metavar="FILE",
        help=(
            "Export the analysis report as a JSON file.\n"
            "Example: --export reports/today.json"
        ),
    )

    parser.add_argument(
        "--investigate-export",
        metavar="FILE",
        help=(
            "Export the root cause investigation as a separate JSON file.\n"
            "Example: --investigate-export reports/investigation.json"
        ),
    )

    return parser


def resolve_levels(args):
    """
    Combine --level and --critical-only into a single list of level strings,
    or return None if no level filter was requested.
    """
    levels = set(args.level) if args.level else set()
    if args.critical_only:
        levels.add("CRITICAL")
    return sorted(levels) if levels else None  # sorted for deterministic output


def main():
    parser = build_parser()
    args = parser.parse_args()

    log_path = args.logfile

    # ── Validate the path before doing any work ───────────────────
    if os.path.isdir(log_path):
        parser.error(f"'{log_path}' is a directory, not a file.")

    print(f"\nAnalysing: {log_path}")

    # ── Load and analyse ──────────────────────────────────────────
    try:
        results = analyzer.analyse(log_path)
    except FileNotFoundError as e:
        parser.error(str(e))
    except OSError as e:
        parser.error(str(e))

    # ── Apply filters ─────────────────────────────────────────────
    # Filtering works on all parsed entries (not just errors), so the user
    # can request --level INFO or --keyword without restriction.
    # The full severity counts in results["counts"] always reflect the entire
    # file; only the displayed entry list is narrowed by the filters.
    active_levels  = resolve_levels(args)
    active_keyword = args.keyword or None

    filtered_results = dict(results)

    if not results.get("empty") and not results.get("no_parseable"):
        # Re-use the already-opened file lines stored by analyse().
        # analyse() doesn't cache them, so we re-read once — the file is
        # already validated and guaranteed to exist at this point.
        from log_detective.analyzer import parse_log_lines, read_log_file
        all_parsed, _ = parse_log_lines(read_log_file(log_path))

        # Step 1: level filter (or keep everything if no level was requested).
        display_entries = (
            filter_by_level(all_parsed, active_levels)
            if active_levels
            else all_parsed
        )

        # Step 2: keyword filter on top of the level-filtered list.
        display_entries = filter_by_keyword(display_entries, active_keyword)

        # Inject the filtered list; the reporter uses "error_entries" for
        # the main listing section, so we reuse that key.
        filtered_results["error_entries"] = display_entries

    # ── Print filter banner if any filters are active ─────────────
    if active_levels or active_keyword:
        reporter.print_filter_summary(active_levels, active_keyword)

    # ── Print the terminal report ─────────────────────────────────
    reporter.print_report(filtered_results)

    # ── Export JSON if requested ──────────────────────────────────
    if args.export:
        # Pass the filtered entries back through results for the export,
        # so the JSON "filtered_entries" section reflects the active filters.
        export_results = dict(results)
        if not results.get("empty") and not results.get("no_parseable"):
            export_results["error_entries"] = filtered_results["error_entries"]
        try:
            export_json(
                export_results,
                args.export,
                active_levels=active_levels,
                active_keyword=active_keyword,
            )
            print(f"  Report exported to: {args.export}\n")
        except ValueError as e:
            print(f"  Export skipped: {e}\n")
        except OSError as e:
            print(f"  Export failed: {e}\n")

    # ── Export investigation JSON if requested ────────────────────
    if args.investigate_export:
        investigation = results.get("investigation", {})
        try:
            export_investigation_json(
                investigation,
                args.investigate_export,
                source_file=log_path,
            )
            print(f"  Investigation exported to: {args.investigate_export}\n")
        except ValueError as e:
            print(f"  Investigation export skipped: {e}\n")
        except OSError as e:
            print(f"  Investigation export failed: {e}\n")


if __name__ == "__main__":
    main()
