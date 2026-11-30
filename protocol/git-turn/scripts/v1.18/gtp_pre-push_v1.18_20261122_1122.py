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
Git Turn Protocol v1.8 - pre-push check. gtp_pre-push_v1.18_20261122_1122.py [claude]
v1.8 = v1.7 + E13 (a "GTP-Turn: T###" line anywhere in the message covers the commit; the commit-msg hook adds it) +
E7/E10 (automation list: defaults + "automation_prefixes" in .turn_close.json; rollout( included). v1.7 text follows:
v1.7 = v1.6 + E2 (home: <repo> T### covered) + E3 (run(<task>): automation commits pass) + E5 (T### or TURN-###).
v1.6 text follows:
Called by .githooks/pre-push (installed by gtp_hook-install_v1.6). AI-agnostic: Claude, ChatGPT/Codex, Gemini, people.
Built from proposal docs/proposals/aws_claude_proposal-gtp-pre-push-hook_v001_20261107_2207.md (prototype v002), changed for v1.6:
 - a pushed commit is covered if its message names a turn (T###) that has a CLAIM or a RECORD on the pushed tip, so the
   "commit and push after every step" rule still works mid-turn (the claim is pushed first, at turn start);
 - commits that only touch claims/ or .githooks/ are always allowed (the claim itself, the hook install);
 - roots come from .turn_close.json (records_root, claims_root) like turn_claim/turn_close;
 - mode from .githooks/gtp-mode: "warn" (default) prints and logs but lets the push through; "block" stops it.
Rules: R1 every commit covered (above) | R2 every turn record touched names its AI (WARN) | R4 no branch delete, no non-fast-forward.
Bypass one push: GTP_BYPASS="<reason>" (logged). Log: .git/gtp-hook.log (local, never committed). Exit 0 pass/warn, 1 blocked.
Dry run: --check <base>..<tip>"""
import datetime, json, os, pathlib, re, subprocess, sys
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
ZERO = "0" * 40
AI = re.compile(r"(?i)\b(claude|chatgpt|codex|gemini|perplexity)")
TURN = re.compile(r"\b(?:TURN-|T)(\d{3,})\b")  # v1.16 E-16a
TOPEXE = ("git.exe", "git.bat", "git.cmd", "node.exe", "npm.cmd", "python.exe", "py.exe", "ssh.exe", "uv.exe", "code.cmd", "claude.exe", "where.exe", "cmd.exe", "powershell.exe")  # E-SW3 (v1.10)
AUTO_DEFAULT = ["run(", "rollout(", "chain(", "watchdog(", "capture(", "auto(", "radar(", "pulse(", "usage:", "start(", "heartbeat(", "status-copy(", "gtp("]

def git(*a, ok=False):
    r = subprocess.run([_GTP_EXE("git"), *a], capture_output=True, text=True, encoding="utf-8", errors="replace")
    return (r.returncode, r.stdout.strip()) if ok else r.stdout.strip()

def cfg():
    c = {"records_root": "turns", "claims_root": "claims", "automation_prefixes": []}
    p = pathlib.Path(".turn_close.json")
    if p.exists():
        try: c.update({k: v for k, v in json.loads(p.read_text(encoding="utf-8")).items() if k in c})
        except ValueError: pass
    c["auto"] = tuple(AUTO_DEFAULT + list(c["automation_prefixes"]))
    return c

def check_range(base, tip, c, problems, warnings):
    tree = git("ls-tree", "-r", "--name-only", tip).splitlines()
    for f in tree:  # E-SW2 / E-SW3 (v1.10): warnings only - never a problem, so never a block
        if f == ".claude/settings.local.json" or f.endswith("/.claude/settings.local.json"):
            w = f"R5 {f} is tracked - Claude Code keeps approved commands there (can hold secrets); untrack it and add it to .gitignore"
            if w not in warnings: warnings.append(w)
        if "/" not in f and f.lower() in TOPEXE:
            w = f"R6 {f} is tracked at the repo top folder - Windows may run it instead of the real tool (CVE-2026-88066)"
            if w not in warnings: warnings.append(w)
    known = set()
    for f in tree:
        if f.startswith(c["records_root"] + "/") or f.startswith(c["claims_root"] + "/"):
            known.update(TURN.findall(pathlib.PurePosixPath(f).name))
    rng = f"{base}..{tip}" if base else tip
    for rec in git("log", "--format=%H%x1f%s%x1f%B%x1e", rng).split("\x1e"):
        rec = rec.strip("\n")
        if not rec:
            continue
        sha, subj, body = (rec.split("\x1f") + ["", ""])[:3]
        files = [f for f in git("diff-tree", "--no-commit-id", "--name-only", "-r", sha).splitlines() if f]
        if files and all((f.startswith((c["claims_root"] + "/", ".githooks/")) or f == ".gitattributes") for f in files):
            continue
        if subj.startswith(c["auto"]):  # E3/E7/E10: declared automation commit
            continue
        stamped = re.findall(r"(?im)^GTP-Turn:\s*((?:TURN-|T)\d{3,})\s*$", body)
        if stamped and any(TURN.findall(x)[0] in known for x in stamped):  # E13: stamped by the commit-msg hook
            continue
        if "home:" in subj.lower() and TURN.search(subj):  # E2: pointer commit for a turn in its home repo
            continue
        named = TURN.findall(subj)
        if not named:
            problems.append(f"R1 {sha[:7]} '{subj[:60]}' names no turn (T###)")
        elif not any(t in known for t in named):
            problems.append(f"R1 {sha[:7]} names {named[0]}, which has no claim or record on {tip[:7]}")
        for f in files:
            if f.startswith(c["records_root"] + "/") and f.endswith(".md") and "INDEX" not in f:
                head = git("show", f"{tip}:{f}")[:800]
                if head and not AI.search(head):
                    warnings.append(f"R2 {f} does not name its AI in its first 800 characters")

def main():
    c, problems, warnings = cfg(), [], []
    mf = pathlib.Path(".githooks/gtp-mode")
    mode = mf.read_text(encoding="utf-8").strip().lower() if mf.exists() else "warn"
    if len(sys.argv) > 2 and sys.argv[1] == "--check":
        base, tip = sys.argv[2].split("..")
        check_range(base, git("rev-parse", tip), c, problems, warnings)
    else:
        for line in sys.stdin:
            parts = line.split()
            if len(parts) != 4:
                continue
            lref, lsha, rref, rsha = parts
            if lsha == ZERO:
                problems.append(f"R4 deleting {rref} is blocked (deletes need Senthil's explicit say-so)"); continue
            if rsha != ZERO and git("merge-base", "--is-ancestor", rsha, lsha, ok=True)[0] != 0:
                problems.append(f"R4 non-fast-forward push to {rref} is blocked"); continue
            check_range(rsha if rsha != ZERO else None, lsha, c, problems, warnings)
    for w in warnings:
        print("GTP WARN", w, file=sys.stderr)
    verdict = "PASS" if not problems else ("BYPASS" if os.environ.get("GTP_BYPASS") else ("WARN" if mode != "block" else "BLOCK"))
    gd = git("rev-parse", "--git-dir")
    if gd:
        with open(os.path.join(gd, "gtp-hook.log"), "a", encoding="utf-8") as f:
            f.write(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} {verdict} mode={mode} problems={problems} warnings={len(warnings)}"
                    + (f" bypass='{os.environ['GTP_BYPASS']}'" if verdict == "BYPASS" else "") + "\n")
    if problems:
        print(f"GTP pre-push {verdict} (mode {mode}):", *problems, sep="\n  ", file=sys.stderr)
    else:
        print("GTP pre-push PASS", file=sys.stderr)
    return 1 if verdict == "BLOCK" else 0

if __name__ == "__main__":
    sys.exit(main())
