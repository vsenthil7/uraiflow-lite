#!/usr/bin/env python3
"""gtp_record-audit v001 - audit turn RECORDS (one row per turn, checks C1-C11). Read-only, never blocks.
[claude, git-protocol-improvement-lab T394, 2026-11-11; experiment for GTP v1.13; from the per-repo copy
 ai-timesheet-workbench scripts/turn_audit/audit_turns.py (v2, T056), which is left unchanged there]

Why a new member: until v1.12 the GTP set had gtp_audit (repo level: pin, hooks, stamps) but no record audit; each repo
carried its own copy of audit_turns.py with three faults (handout ats-page02 v001 gap 2, ats-chain v002 gap 8):
  gap 8  the glob `T0NN-*.md` also matched `T0NN-usage-measured.md` and audited that file instead of the record;
  gap 2  on Windows C8/C11 were NO for every turn (backslash paths; `python3` not on PATH);
         with no arguments it printed an empty table and exit 0, so a close that "ran the audit" checked nothing.
Fixes: records are `T###-HHMM-<topic>[_retro].md` first; helper files (`-usage-`, `.claim`) never count; paths are
normalised to `/`; child Python is sys.executable; no argument = the newest 10 turns. Exit 0 always (warn mode,
rule 65); the last line is `RECORD-AUDIT: <n> turns, <k> with NO` so a close can grep it.

Usage (repo root):  python -I gtp_record-audit_<ver>.py [T045 T047 ...] [--newest N]
"""
import argparse, glob, os, re, subprocess, sys

VERSION = "gtp_record-audit v1.18"
HERE = os.path.dirname(os.path.abspath(__file__))
CHECKS = [
    ("C1 record file", "turns/YYYY/MM/DD/T###-HHMM-*.md exists (helper files like -usage-measured never count)"),
    ("C2 Read at", "Metadata has `Read at:`"),
    ("C3 user input", "`## USER INPUT` + input fidelity label"),
    ("C4 reply", "`## ASSISTANT RESPONSE` + response fidelity label"),
    ("C5 actions", "`## ACTIONS / RESULTS`"),
    ("C6 usage", "`## USAGE` with a label + a CSV named in it exists"),
    ("C7 evidence block", "reply ends with Git Evidence: Repo, Turn, Commit, Verified, Usage, Research, Gaps"),
    ("C8 timeline", "index/timeline.md has a line naming the record (skipped as '-' when the repo has no timeline)"),
    ("C9 one commit", "exactly one `turn(...): T###` commit adds the record"),
    ("C10 pushed", "that commit is on origin/main"),
    ("C11 secrets", "secret scan clean on the commit's files (re-run now)"),
]
HELPER = re.compile(r"-usage-|usage-measured|\.claim$", re.I)


def norm(p):
    return p.replace("\\", "/")


def sh(*a):
    return subprocess.run(list(a), capture_output=True, text=True).stdout


def records_for(t):
    """The record file(s) of turn t, best first. Never a helper file."""
    exact = sorted(norm(f) for f in glob.glob(f"turns/*/*/*/{t}-[0-9][0-9][0-9][0-9]-*.md"))
    other = sorted(norm(f) for f in glob.glob(f"turns/*/*/*/{t}-*.md"))
    other = [f for f in other if f not in exact and not HELPER.search(os.path.basename(f))]
    return [f for f in exact if not HELPER.search(os.path.basename(f))] + other


def newest_turns(n):
    ids = {}
    for f in glob.glob("turns/*/*/*/*.md"):
        m = re.match(r"^(T\d{3,})-", os.path.basename(f))
        if m and not HELPER.search(os.path.basename(f)):
            ids[m.group(1)] = int(m.group(1)[1:])
    return [t for t, _ in sorted(ids.items(), key=lambda kv: kv[1])][-n:]


def secret_scan_cmd():
    hits = sorted(glob.glob(os.path.join(HERE, "gtp_secret-scan_*.py")))  # v1.18 E-18c: the bound scanner first
    if hits:
        return [sys.executable, "-I", hits[-1]]
    for c in ("scripts/secret_scan.py",):
        if os.path.isfile(c):
            return [sys.executable, "-I", c]
    return None


def audit(turns):
    timeline = open("index/timeline.md", encoding="utf-8").read() if os.path.isfile("index/timeline.md") else None
    repairs = {norm(f): open(f, encoding="utf-8").read() for f in glob.glob("repairs/*.md")}
    scan = secret_scan_cmd()
    rows, notes = [], []
    for t in turns:
        files = records_for(t)
        if not files:
            rows.append((t, ["NO"] + ["-"] * (len(CHECKS) - 1)))
            notes.append(f"{t}: no record file")
            continue
        f = files[0]
        s = open(f, encoding="utf-8").read()
        r = {"C1": True}
        r["C2"] = bool(re.search(r"^- Read at[^:\n]*: \w+", s, re.M))
        r["C3"] = "## USER INPUT" in s and "User input fidelity:" in s
        r["C4"] = "## ASSISTANT RESPONSE" in s and "Assistant response fidelity:" in s
        r["C5"] = "## ACTIONS / RESULTS" in s
        csvs = re.findall(r"usage/[\w/.\-]+\.csv", s)
        r["C6"] = bool(re.search(r"^## USAGE \((MEASURED|USER-STATED|ESTIMATE|UNAVAILABLE)", s, re.M)) and bool(csvs) \
            and all(glob.glob(c) for c in csvs)
        ev = s.split("Git Evidence")[-1] if "Git Evidence" in s else ""
        need = ["- Repo:", "- Turn:", "- Commit:", "- Verified:", "- Usage:", "- Research:", "- Gaps:"]
        missing = [n[2:-1] for n in need if n not in ev]
        r["C7"] = not missing
        if missing:
            fix = [p for p, txt in repairs.items() if re.search(rf"\b{t}\b", txt) and missing[0] in txt]
            notes.append(f"{t}: Git Evidence block missing {', '.join(missing)}" + (f" - REPAIRED in {fix[0]}" if fix else ""))
            if fix:
                r["C7"] = "REPAIRED"
        r["C8"] = "-" if timeline is None else (os.path.basename(f) in timeline)
        log = [l for l in sh("git", "log", "origin/main", "--format=%h %s", "--diff-filter=A", "--", f).split("\n") if l.strip()]
        r["C9"] = len(log) == 1 and re.search(rf"turn\(\w[\w-]*\): {t}\b", log[0]) is not None
        sha = log[0].split()[0] if log else ""
        r["C10"] = bool(sha) and sha in sh("git", "log", "origin/main", "--format=%h")
        if sha and scan:
            changed = [x for x in sh("git", "show", "--name-only", "--format=", sha).split("\n") if x]
            o = subprocess.run(scan + changed, capture_output=True, text=True)
            r["C11"] = o.returncode == 0 and "0 blocking" in o.stdout
        else:
            r["C11"] = "-" if not scan else False
        cells = []
        for c in CHECKS:
            v = r[c[0].split()[0]]
            cells.append(v if v in ("REPAIRED", "-") else ("OK" if v else "NO"))
        rows.append((t, cells))
        notes.append(f"{t}: record `{f}` - commit {sha or 'none'}" + (f" (also found: {', '.join(files[1:])})" if files[1:] else ""))
    return rows, notes


def main(argv=None):
    ap = argparse.ArgumentParser(prog="gtp_record-audit")
    ap.add_argument("turns", nargs="*")
    ap.add_argument("--newest", type=int, default=10)
    a = ap.parse_args(argv)
    turns = a.turns or newest_turns(a.newest)
    rows, notes = audit(turns)
    print(f"{VERSION} - turns: {' '.join(turns) or 'none found'}")
    print("| Turn | " + " | ".join(c[0] for c in CHECKS) + " |")
    print("|---" * (len(CHECKS) + 1) + "|")
    bad = 0
    for t, cells in rows:
        print(f"| {t} | " + " | ".join(cells) + " |")
        bad += "NO" in cells
    print("\nChecks:")
    for c in CHECKS:
        print(f"- **{c[0]}** - {c[1]}")
    print("\nEvidence:")
    for n in notes:
        print(f"- {n}")
    print(f"\nRECORD-AUDIT: {len(rows)} turns, {bad} with NO")
    return 0


if __name__ == "__main__":
    sys.exit(main())
