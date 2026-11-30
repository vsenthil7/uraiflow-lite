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
Git Turn Protocol v1.8 - commit-msg hook. gtp_commit-msg_v1.18_20261122_1122.py [claude]
Adds "GTP-Turn: T###" to every commit message while a turn is claimed in this clone, so commits made inside a turn are
linked to it without the AI having to remember (E13: thousands of work commits named no turn). The active turn is written
by gtp_turn-claim_v1.8 to <git-dir>/gtp-active-turn (JSON: turn, claimed_at, session) and counts as stale after 12 hours.
Never blocks a commit: on any problem it leaves the message as it is (exit 0). Skips messages that already name a turn."""
import datetime as dt, json, os, re, subprocess, sys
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
def main():
    if len(sys.argv) < 2:
        return 0
    msgf = sys.argv[1]
    try:
        raw = open(msgf, "rb").read()
        if raw.startswith(b"\xef\xbb\xbf"):  # v1.13 (S4): PowerShell 5 `-Encoding utf8` writes a BOM
            open(msgf, "wb").write(raw[3:])
            print("gtp commit-msg: removed a UTF-8 BOM from the start of the message (GTP v1.13, S4)", file=sys.stderr)
        gd = subprocess.run([_GTP_EXE("git"), "rev-parse", "--git-dir"], capture_output=True, text=True).stdout.strip()
        af = os.path.join(gd, "gtp-active-turn")
        if not os.path.exists(af):
            return 0
        a = json.load(open(af, encoding="utf-8"))
        when = dt.datetime.fromisoformat(a["claimed_at"])
        if (dt.datetime.now(when.tzinfo) - when).total_seconds() > 12 * 3600:
            return 0
        msg = open(msgf, encoding="utf-8").read()
        first = msg.split("\n", 1)[0]
        if re.search(r"(?im)^GTP-Turn:", msg) or re.search(r"\b(?:TURN-|T)\d{3,}\b", first) or first.startswith(("Merge ", "claim(", "gtp(")):
            return 0
        body = msg.rstrip("\n")
        sep = "\n" if re.search(r"(?m)^[A-Za-z-]+: .+$", body.split("\n")[-1]) and "\n\n" in body else "\n\n"
        open(msgf, "w", encoding="utf-8").write(body + sep + f"GTP-Turn: {a['turn']}\n")
    except Exception as e:
        print(f"gtp commit-msg: left message unchanged ({e})", file=sys.stderr)
    return 0
if __name__ == "__main__":
    sys.exit(main())
