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
[GTP v1.8, 2026-11-08 05:26, claude: v1.7 + after a claim, writes <git-dir>/gtp-active-turn so the commit-msg hook stamps GTP-Turn]
[GTP v1.7, 2026-11-07 22:35, claude: = v1.6 turn-claim, calling gtp_hook-install_v1.7 --ensure]
[GTP v1.6, 2026-11-07 22:15, claude: v1.5 + main() first runs gtp_hook-install_v1.6 --ensure, so the pre-push hook heals itself in every clone]
Claim the next turn number at the START of a turn (Git Turn Protocol v1.3, §2b P1). [claude, T016]

Run from the repo root as the first write of a turn, right after the pull:
  python3 -I scripts/turn_claim/turn_claim.py --ai claude --topic "short topic" [--session ID]
Prints the claimed id (e.g. T016) on the last line of stdout. Use that id for the turn record.

Why: in v1.2 a number was owned only once the turn record was pushed, at the END of the turn. A long turn
(waiting on a run, a lock, a review) used a number in chat for many minutes while other pages took it
(youtube-capture-workbench, 2026-10-18: two T040s and two T041s pushed by parallel pages).
A claim is a tiny file pushed FIRST, so the number is owned before any work is done.

Steps:
 1. git pull --rebase --autostash origin main; git fetch origin main.
 2. Taken numbers = turn records under records_root + claim files under claims_root, both on origin/main.
    If this session already holds an unused claim for the same topic, print it and stop (safe to re-run).
 3. Next free = highest taken + 1. Write claims/YYYY/MM/DD/T###-<session>.claim (one line of facts).
 4. Commit only that file: `claim(<ai>): T### <topic>`, push.
 5. Push rejected (another page pushed first - git refuses a non-fast-forward push and leaves the remote
    unchanged): undo our own unpushed claim commit, move our claim file aside, pull, go to 2. Up to 5 tries.
 6. Check `git ls-remote origin main` == local head.

A claim file is never edited or removed: it is the record that the number was taken, by whom and when.
A claim with no turn record later is visible in `claims/` (an abandoned turn) - repairs/ can explain it.
Never forces a push, never deletes branches, never rewrites pushed history.
Per-repo settings: the same optional `.turn_close.json` as turn_close.py (records_root, prefix, width) plus
`claims_root` (default "claims").
Exit codes: 0 claimed (or reused), 3 push failed 5x, 4 verify failed, 5 git problem / conflict.
"""
import argparse, datetime as dt, json, os, re, subprocess, sys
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
from zoneinfo import ZoneInfo

try:
    TZ = ZoneInfo("Europe/London")
except Exception:  # GTP v1.13 (T394 11:25): a Python without tzdata (C:\Python314 on senbhu, python -I) - the PC's own offset
    import datetime as _gtp_dt
    TZ = _gtp_dt.datetime.now().astimezone().tzinfo
DEFAULTS = {"records_root": "turns", "claims_root": "claims", "prefix": "T", "width": 3}
TRIES = 5


class Stop(Exception):
    def __init__(self, code, msg):
        super().__init__(msg)
        self.code = code


def git(*a, check=True):
    r = subprocess.run([_GTP_EXE("git"), *a], capture_output=True, text=True)
    if check and r.returncode:
        raise Stop(5, f"git {' '.join(a)} failed: {r.stdout}{r.stderr}")
    return r


def out(*a):
    return git(*a).stdout.strip()


def log(msg):
    print(f"[turn_claim] {msg}", file=sys.stderr)


def load_cfg():
    cfg = dict(DEFAULTS)
    if os.path.exists(".turn_close.json"):
        with open(".turn_close.json", encoding="utf-8") as f:
            extra = json.load(f)
        cfg.update({k: v for k, v in extra.items() if k in DEFAULTS})  # other keys belong to turn_close
    return cfg


def numbers_on_remote(cfg):
    """{number: [paths]} for turn records and claim files on origin/main."""
    idre = re.compile(rf"^(?:RETRO-)?{re.escape(cfg['prefix'])}(\d+)-")
    found = {}
    for root in (cfg["records_root"], cfg["claims_root"]):
        names = git("ls-tree", "-r", "--name-only", "origin/main", root, check=False).stdout.splitlines()
        for n in names:
            m = idre.match(os.path.basename(n))
            if m:
                found.setdefault(int(m.group(1)), []).append(n)
    return found


def own_unused_claim(cfg, session, topic, found):
    """A claim by this session for this topic whose number has no turn record yet."""
    for num, paths in sorted(found.items()):
        claims = [p for p in paths if p.startswith(cfg["claims_root"] + "/") and p.endswith(f"-{session}.claim")]
        records = [p for p in paths if p.startswith(cfg["records_root"] + "/")]
        for c in claims:
            body = out("show", f"origin/main:{c}")
            if not records and f"topic: {topic}" in body:
                return num, c
    return None


def sync():
    r = git("pull", "--rebase", "--autostash", "origin", "main", check=False)
    if r.returncode:
        raise Stop(5, f"pull failed — conflict left for a human, nothing overwritten:\n{r.stdout}{r.stderr}")
    git("fetch", "origin", "main")


def claim_once(cfg, a, now):
    found = numbers_on_remote(cfg)
    reuse = own_unused_claim(cfg, a.session, a.topic, found)
    if reuse:
        log(f"this session already holds {reuse[1]} for this topic — reusing it")
        return f"{cfg['prefix']}{reuse[0]:0{cfg['width']}d}", reuse[1], None
    num = (max(found) if found else 0) + 1
    tid = f"{cfg['prefix']}{num:0{cfg['width']}d}"
    path = f"{cfg['claims_root']}/{now:%Y/%m/%d}/{tid}-{a.session}.claim"
    os.makedirs(os.path.dirname(path), exist_ok=True)
    utc = now.astimezone(dt.timezone.utc)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(f"turn: {tid}\nai: {a.ai}\nsession: {a.session}\ntopic: {a.topic}\n"
                f"claimed: {now:%Y-%m-%d %H:%M} Europe/London ({utc:%Y-%m-%dT%H:%M:%SZ})\n"
                f"read_at: {out('rev-parse', '--short', 'origin/main')}\n")
    git("add", "--", path)
    msg = f"claim({a.ai}): {tid} {a.topic}" + ("\n\n" + "\n".join(a.trailer) if a.trailer else "")
    git("commit", "-q", "-m", msg, "--", path)
    return tid, path, out("rev-parse", "HEAD")


def _gtp_active(tid, a):
    """GTP v1.8: remember the claimed turn for the commit-msg hook (local, never committed). Never fatal."""
    try:
        gd = subprocess.run([_GTP_EXE("git"), "rev-parse", "--git-dir"], capture_output=True, text=True).stdout.strip()
        with open(os.path.join(gd, "gtp-active-turn"), "w", encoding="utf-8") as f:
            json.dump({"turn": tid, "claimed_at": dt.datetime.now(TZ).isoformat(), "session": a.session, "ai": a.ai}, f)
    except Exception as e:
        print(f"gtp-active-turn not written: {e}", file=sys.stderr)


def main(argv=None):
    try:  # GTP v1.6: make sure the pre-push hook is installed in this clone (never fatal)
        _hi = os.path.join(os.path.dirname(os.path.abspath(__file__)), "gtp_hook-install_v1.18_20261122_1122.py")
        subprocess.run([sys.executable, "-X", "utf8", _hi, "--ensure"], check=False)
    except Exception as _e:
        print(f"hook-install skipped: {_e}", file=sys.stderr)
    ap = argparse.ArgumentParser(prog="turn_claim")
    ap.add_argument("--ai", required=True)
    ap.add_argument("--session", default=None,
                    help="short session id (default: first 8 chars of the newest ~/.claude/projects/*/*.jsonl name; "
                         "turn_close.py uses the same default, so the two match)")
    ap.add_argument("--topic", required=True)
    ap.add_argument("--trailer", action="append", default=[])
    a = ap.parse_args(argv)
    if a.session is None:
        import glob
        logs = sorted(glob.glob(os.path.expanduser("~/.claude/projects/*/*.jsonl")), key=os.path.getmtime)
        a.session = os.path.basename(logs[-1])[:8] if logs else ""
    if not re.fullmatch(r"[A-Za-z0-9_]{4,40}", a.session):
        print("session must be 4-40 letters, digits or _", file=sys.stderr)
        return 5
    if "\n" in a.topic:
        print("topic must be one line", file=sys.stderr)
        return 5
    cfg = load_cfg()
    try:
        for attempt in range(1, TRIES + 1):
            sync()
            tid, path, commit = claim_once(cfg, a, dt.datetime.now(TZ))
            if commit is None:
                _gtp_active(tid, a)
                print(tid)
                return 0
            p = git("push", "origin", "HEAD:main", check=False)
            if p.returncode == 0:
                git("fetch", "origin", "main")
                if out("ls-remote", "origin", "main").split()[0] != out("rev-parse", "HEAD"):
                    raise Stop(4, "pushed, but ls-remote does not match the local head")
                log(f"claimed {tid}: {path} (try {attempt})")
                _gtp_active(tid, a)
                print(tid)
                return 0
            log(f"push rejected on try {attempt} (another page pushed first): {p.stderr.strip().splitlines()[-1] if p.stderr.strip() else ''}")
            if out("rev-parse", "HEAD") == commit:  # our own unpushed claim commit only
                git("reset", "-q", "--soft", "HEAD~1")
                git("restore", "-q", "--staged", "--", path)
                aside = path + f".rejected-try{attempt}"
                os.replace(path, aside)  # keep our unpushed attempt on disk (untracked), never pushed
                log(f"moved our unpushed claim aside: {aside}")
        raise Stop(3, f"push failed {TRIES} times")
    except Stop as e:
        print(f"[turn_claim] STOP: {e}", file=sys.stderr)
        return e.code


if __name__ == "__main__":
    sys.exit(main())
