"""
investigation_reporter.py
-------------------------
Formats and prints the root cause investigation report to the terminal.
Receives the dict returned by investigator.investigate() and prints it.
No investigation logic lives here.
"""

MAX_MSG_WIDTH = 120


def _truncate(text, max_width=MAX_MSG_WIDTH):
    if len(text) <= max_width:
        return text
    return text[: max_width - 3] + "..."


def _divider(char="-", width=64):
    return char * width


def _section(title):
    print(f"\n{_divider()}")
    print(f"  {title}")
    print(_divider())


def _print_findings(findings, label):
    """Print a numbered list of findings with their evidence entries."""
    if not findings:
        print(f"  No {label.lower()} found.")
        return
    for i, f in enumerate(findings, 1):
        print(f"  [{i}] {_truncate(f['finding'])}")
        for ev in f.get("evidence", []):
            msg = _truncate(ev["message"])
            print(f"       {ev['timestamp']}  [{ev['level']}]  {msg}")
        print()


def print_investigation(report):
    """
    Print the Root Cause Investigation section.

    Always called from reporter.print_report() so the section appears in
    every report.  When there are no findings a concise one-line message is
    printed and the function returns immediately.
    """
    _section("Root Cause Investigation")

    total = report.get("total_findings", 0)
    if total == 0:
        print("  No investigation findings. The log contains no actionable error patterns.")
        return

    # Category counts for the summary line.
    n_obs  = len(report.get("confirmed_observations", []))
    n_cor  = len(report.get("possible_correlations",  []))
    n_hyp  = len(report.get("hypotheses",             []))

    parts = []
    if n_obs:
        parts.append(f"{n_obs} confirmed observation{'s' if n_obs != 1 else ''}")
    if n_cor:
        parts.append(f"{n_cor} possible correlation{'s' if n_cor != 1 else ''}")
    if n_hyp:
        parts.append(f"{n_hyp} {'hypothesis' if n_hyp == 1 else 'hypotheses'}")
    print(f"  {', '.join(parts)}.\n")

    # ── Confirmed observations ────────────────────────────────────
    if n_obs:
        print("  CONFIRMED OBSERVATIONS")
        print(f"  {'-' * 54}")
        _print_findings(report["confirmed_observations"], "confirmed observations")

    # ── Possible correlations ─────────────────────────────────────
    if n_cor:
        print("  POSSIBLE CORRELATIONS")
        print(f"  {'-' * 54}")
        _print_findings(report["possible_correlations"], "possible correlations")

    # ── Hypotheses ────────────────────────────────────────────────
    if n_hyp:
        print("  HYPOTHESES  (require further investigation)")
        print(f"  {'-' * 54}")
        _print_findings(report["hypotheses"], "hypotheses")

    # ── Debugging steps ───────────────────────────────────────────
    steps = report.get("debugging_steps", [])
    if steps:
        print("  SUGGESTED DEBUGGING STEPS")
        print(f"  {'-' * 54}")
        for i, step in enumerate(steps, 1):
            print(f"  {i}. {step}")
        print()
