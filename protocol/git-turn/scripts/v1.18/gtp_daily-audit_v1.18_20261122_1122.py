#!/usr/bin/env python3
"""[GTP v1.18, 2026-11-22 11:22, claude: = v1.17 + secret scan that judges the value, vendored paths, baseline, AI judge, one scanner, a step holds only the hit files; this script: see INDEX.md]
[GTP v1.17, 2026-11-11 17:10, claude: = v1.16 + scoped hooks switched on only when their script exists (Windows runs hooks without +x); this script: see INDEX.md]
[GTP v1.16, 2026-11-11 17:06, claude: = v1.15 + long turn ids (T + 3 or more digits), hooks follow the pin at every start, the pin moves by itself; this script: see INDEX.md]
[GTP v1.15, 2026-11-11 13:11, claude: = v1.14 + close stages its reply file, <PC-DATE>/<PC-HHMM> tokens and no doubled date, one Git Evidence block (hand-written ones stripped, K8); this script: see INDEX.md]
[GTP v1.14, 2026-11-11 12:05, claude: = v1.13 + helper files never hold a turn number, --include folders, reply printed on a failed push, <PC-TIME> filled at close; this script: see INDEX.md]
[GTP v1.13, 2026-11-11 11:20, claude: = v1.12 + record-audit, pending-add (new members); chat-turn step/stamp/move-pin/snapshot/K6/K7/also-touched; turn-close paths+usage; commit-msg BOM strip; hook-install exec bit; audit root message; this script: see INDEX.md]
[GTP v1.12, 2026-11-10 23:03, claude: = v1.11 + gtp_chat-turn (start/close for chat pages, new member) + record template (turn class, clock lines); this script: version stamp only]
[GTP v1.11, 2026-11-10 11:18, claude: = v1.10 + E-SW5 (13 more warn-only in-command patterns) + E-SW6 (env-var lookup is not a secret, lesson L001) + E-SW7 (<pwd>/<value> placeholders) - secret-scan only; other scripts: version stamp only]
[GTP v1.10, 2026-11-09 12:12, claude: = v1.9 + E-SW1..3 (warn-only security checks: in-command passwords, tracked .claude/settings.local.json, top-folder git.exe) + E-SW4 (git/gh by absolute path, never from the repo folder)]
[GTP v1.9, 2026-11-08 09:43, claude: = v1.8 + E14 (gtp( is automation; .gitattributes counts as hook infrastructure)]
Git Turn Protocol v1.8 - daily audit job, safe on many PCs. gtp_daily-audit_v1.18_20261122_1122.py [claude]
v1.8 = v1.7 + --job <name> (lease folder leases/<job>/) and --lease-only (take the lease and stop; for the two-PC race test E12),
and it runs the v1.8 audit. v1.7 text follows:
Run by the shared scheduled-task runner (rule 42) on every PC that has it registered. Only ONE PC does the work per day:
  1. pull the lease repo; if leases/gtp-daily-audit/YYYY/MM/DD.lease already exists -> another PC did it -> exit 0.
  2. write that lease (host, time), commit only it as `run(gtp-daily-audit): lease <date> <host>`, push.
     Push rejected = another PC pushed first: if origin now has the lease, move ours aside into .git/ (never deleted),
     undo only our own unpushed lease commit, exit 0. Same rule as turn claims: git's non-fast-forward refusal picks one winner.
  3. refresh a partial clone of every repo of the owner (new repos are cloned, old ones pulled) under --sparse-root,
     reading only protocol/, .turn_close.json, .githooks/ (no working files needed for the audit).
  4. run gtp_audit_v1.7 over --root folders + --sparse-root, write audit/daily/YYYY/MM/DD/<name>.md in the lease repo,
     commit it as `run(gtp-daily-audit): report <date>`, push.
Never touches develop\\codex (pass only Claude's roots). Never force-pushes, never deletes.
Args: --lease-repo <path> --root <path> [--root ...] --sparse-root <path> [--owner vsenthil7] [--days 7]"""
import argparse, datetime as dt, os, pathlib, socket, subprocess, sys
import os as _gtp_os  # E-SW4 (GTP v1.10): never start git/gh from the repo folder (CVE-2026-88066 class)
_gtp_os.environ["NoDefaultCurrentDirectoryInExePath"] = "1"  # child processes: Windows skips the current folder
_GTP_FOUND = {}
def _GTP_EXE(name):
    """Absolute path of a tool on PATH, skipping the current folder and relative PATH entries."""
    if name in _GTP_FOUND:
        return _GTP_FOUND[name]
    here = _gtp_os.path.normcase(_gtp_os.path.abspath(_gtp_os.getcwd()))
    exts = [""] if _gtp_os.name != "nt" else [e for e in _gtp_os.environ.get("PATHEXT", ".EXE;.CMD;.BAT").split(";") if e]
    for d in _gtp_os.environ.get("PATH", "").split(_gtp_os.pathsep):
        d = d.strip().strip('"')
        if not d or not _gtp_os.path.isabs(d) or _gtp_os.path.normcase(_gtp_os.path.abspath(d)) == here:
            continue
        for e in exts:
            p = _gtp_os.path.join(d, name + e)
            if _gtp_os.path.isfile(p):
                _GTP_FOUND[name] = p
                return p
    _GTP_FOUND[name] = name  # not found on PATH: same behaviour as before (logged by the caller's error, if any)
    return name
HERE = pathlib.Path(__file__).resolve().parent
def git(cwd, *a):
    r = subprocess.run([_GTP_EXE("git"), *a], cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    return r.returncode, (r.stdout + r.stderr).strip()
def log(m): print(f"{dt.datetime.now():%Y-%m-%d %H:%M:%S} {m}", flush=True)
def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--lease-repo", required=True); ap.add_argument("--root", action="append", default=[])
    ap.add_argument("--sparse-root", required=True); ap.add_argument("--owner", default="vsenthil7"); ap.add_argument("--days", type=int, default=7)
    ap.add_argument("--job", default="gtp-daily-audit"); ap.add_argument("--lease-only", action="store_true")
    a = ap.parse_args()
    lr, today, host = pathlib.Path(a.lease_repo), dt.date.today(), socket.gethostname()
    rel = f"leases/{a.job}/{today:%Y/%m/%d}.lease"
    git(lr, "pull", "-q", "--rebase", "--autostash")
    if (lr / rel).exists():
        log(f"LEASE already taken today: {(lr / rel).read_text().strip()} -> nothing to do"); return 0
    (lr / rel).parent.mkdir(parents=True, exist_ok=True)
    (lr / rel).write_text(f"host={host} time={dt.datetime.now():%Y-%m-%d %H:%M:%S}\n", encoding="utf-8")
    git(lr, "add", "--", rel)
    git(lr, "commit", "-q", "-m", f"run({a.job}): lease {today} {host}", "--", rel)
    mine = git(lr, "rev-parse", "HEAD")[1]
    c, o = git(lr, "push", "-q")
    if c:
        git(lr, "fetch", "-q")
        if git(lr, "cat-file", "-e", f"origin/main:{rel}")[0] == 0 and git(lr, "rev-parse", "HEAD")[1] == mine:
            git(lr, "reset", "-q", "--mixed", "HEAD~1")
            os.replace(lr / rel, pathlib.Path(git(lr, "rev-parse", "--git-dir")[1] if os.path.isabs(git(lr, "rev-parse", "--git-dir")[1]) else lr / ".git") / f"lease-lost-{today}.txt")
            log("LEASE lost to another PC -> skip"); return 0
        log(f"LEASE push failed: {o[:200]}"); return 8
    log(f"LEASE taken by {host}")
    if a.lease_only:
        return 0
    sp = pathlib.Path(a.sparse_root); sp.mkdir(parents=True, exist_ok=True)
    names = subprocess.run([_GTP_EXE("gh"), "repo", "list", a.owner, "--limit", "1000", "--json", "name", "--jq", ".[].name"],
                           capture_output=True, text=True, encoding="utf-8").stdout.split()
    fresh = 0
    for n in names:
        d = sp / n
        if not (d / ".git").exists():
            if git(sp, "clone", "-q", "--filter=blob:none", "--no-checkout", f"https://github.com/{a.owner}/{n}.git", n)[0]:
                log(f"clone failed {n}"); continue
            git(d, "sparse-checkout", "set", "--no-cone", "/protocol/", "/.turn_close.json", "/.githooks/")
            git(d, "checkout", "-q"); fresh += 1
        else:
            git(d, "pull", "-q")
    log(f"REFRESH {len(names)} repos ({fresh} newly cloned)")
    out = lr / f"audit/daily/{today:%Y/%m/%d}/ajh_claude_gtp-daily-audit_v001_{dt.datetime.now():%Y%m%d_%H%M}.md"
    roots = [x for x in a.root if "codex" not in x.lower()] + [str(sp)]
    args = [sys.executable, "-X", "utf8", str(HERE / "gtp_audit_v1.18_20261122_1122.py"), "--days", str(a.days), "--out", str(out)]
    for r in roots: args += ["--root", r]
    rc = subprocess.run(args).returncode
    if rc:
        log(f"AUDIT failed exit {rc}"); return rc
    relo = out.relative_to(lr).as_posix()
    git(lr, "add", "--", relo)
    git(lr, "commit", "-q", "-m", f"run({a.job}): report {today} {host}", "--", relo)
    c, o = git(lr, "push", "-q")
    if c:
        git(lr, "pull", "-q", "--rebase", "--autostash"); c, o = git(lr, "push", "-q")
    log(f"REPORT {relo} push exit {c}")
    return 0 if c == 0 else 8
if __name__ == "__main__":
    sys.exit(main())
