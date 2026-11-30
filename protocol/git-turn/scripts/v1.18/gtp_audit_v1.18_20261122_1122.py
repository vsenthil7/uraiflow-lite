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
Git Turn Protocol v1.8 - audit (v1.7 + E13 GTP-Turn lines, E7/E10 automation list, E11 one row per GitHub repo). v1.7: audit (v1.6 + E2 E3 E5 E6; automation commits counted apart). Original v1.6: daily audit across many clones (the backstop for hooks that are off or skipped). [claude]
gtp_audit_v1.6_20261107_2215.py --root <folder> [--root <folder> ...] [--days 7] --out <report.md>
Read-only: never changes a repo. For every git clone directly under each root it reports:
  pin (GTP version named in protocol/PROTOCOL_PIN.md), hook state (core.hooksPath + .githooks/pre-push + mode),
  commits in the last N days whose subject names no turn or a turn with no claim/record (= what R1 would flag),
  claims older than 12 h with no turn record (opened turns never closed), dirty files, unpushed commits.
Why a PC audit and not CI on every push: private-repo GitHub Actions minutes are limited (2,000/month on Free) and
server-side push rules need a paid plan; this audit costs nothing and also covers clones where the hook is off."""
import argparse, datetime as dt, json, pathlib, re, subprocess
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
TURN = re.compile(r"\b(?:TURN-|T)(\d{3,})\b")  # v1.16 E-16a
AUTO_DEFAULT = ["run(", "rollout(", "chain(", "watchdog(", "capture(", "auto(", "radar(", "pulse(", "usage:", "start(", "heartbeat(", "status-copy("]
def git(cwd, *a):
    return subprocess.run([_GTP_EXE("git"), *a], cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace").stdout.strip()
def audit(d, days):
    c = {"records_root": "turns", "claims_root": "claims", "automation_prefixes": []}
    tc = d / ".turn_close.json"
    if tc.exists():
        try: c.update({k: v for k, v in json.loads(tc.read_text(encoding="utf-8")).items() if k in c})
        except ValueError: pass
    pin = d / "protocol/PROTOCOL_PIN.md"
    pl = [l for l in pin.read_text(encoding="utf-8", errors="replace").splitlines() if l.lower().startswith("protocol:")] if pin.exists() else []
    pv = re.findall(r"v1\.\d+", pl[0])[:1] if pl else []
    tree = git(d, "ls-tree", "-r", "--name-only", "HEAD").splitlines()
    rec = {t for f in tree if f.startswith(c["records_root"] + "/") for t in TURN.findall(pathlib.PurePosixPath(f).name)}
    cla = {}
    for f in tree:
        if f.startswith(c["claims_root"] + "/"):
            for t in TURN.findall(pathlib.PurePosixPath(f).name):
                cla[t] = f
    known = rec | set(cla)
    since = (dt.datetime.now() - dt.timedelta(days=days)).strftime("%Y-%m-%d")
    autop = tuple(AUTO_DEFAULT + list(c["automation_prefixes"]))
    recs = [r.strip("\n").split("\x1f") for r in git(d, "log", f"--since={since}", "--format=%s%x1f%B%x1e").split("\x1e") if r.strip("\n")]
    subjects = [r[0] for r in recs]
    auto = sum(s.startswith(autop) for s in subjects)
    def _stamped(b): return any(TURN.findall(x)[0] in known for x in re.findall(r"(?im)^GTP-Turn:\s*((?:TURN-|T)\d{3,})\s*$", b))
    uncovered = [r[0] for r in recs
                 if not r[0].startswith(("gtp(v1.", "claim(", "ajh back-link") + autop) and not ("home:" in r[0].lower() and TURN.search(r[0]))
                 and not any(t in known for t in TURN.findall(r[0])) and not _stamped(r[1] if len(r) > 1 else "")]
    old = []
    for t, f in cla.items():
        if t not in rec:
            when = git(d, "log", "-1", "--format=%ct", "--", f)
            if when and (dt.datetime.now().timestamp() - int(when)) > 12 * 3600:
                old.append(t)
    hp = git(d, "config", "--get", "core.hooksPath")
    mf = d / ".githooks/gtp-mode"
    mode = mf.read_text().strip() if mf.exists() else ""
    hook = "on" if hp == ".githooks" and (d / ".githooks/pre-push").exists() else "off"
    dirty = len(git(d, "status", "--porcelain").splitlines())
    ahead = git(d, "rev-list", "--count", "@{u}..HEAD") or "?"
    url = git(d, "config", "--get", "remote.origin.url").rstrip("/").removesuffix(".git").lower()
    return {"url": url, "local": "_ajh_sparse" not in str(d), "repo": d.name, "pin": max(pv, key=lambda v: int(v.split('.')[1])) if pv else "none", "hook": hook, "mode": mode or "-",
            "uncovered": len(uncovered), "automation": auto, "example": (uncovered[0][:60] if uncovered else ""), "open_claims": len(old), "dirty": dirty, "unpushed": ahead}
def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--root", action="append", required=True); ap.add_argument("--days", type=int, default=7)
    ap.add_argument("--out", required=True); a = ap.parse_args()
    rows = []
    for r in a.root:
        for d in sorted(pathlib.Path(r).iterdir()):
            if (d / ".git").exists():
                try: rows.append(audit(d, a.days))
                except Exception as e: rows.append({"repo": d.name, "pin": "ERROR", "hook": "?", "mode": "?", "uncovered": 0, "automation": 0, "example": str(e)[:60], "open_claims": 0, "dirty": 0, "unpushed": "?"})
    if not rows:  # v1.13 (A9)
        print(f"gtp_audit: 0 clones under {', '.join(a.root)} - did you mean the PARENT folder (e.g. --root ..)? Nothing audited.")
        raise SystemExit(1)
    merged = {}
    for r in rows:  # E11: one row per GitHub repo; hook/dirty/unpushed from the local working clone if there is one
        k = r.get("url") or r["repo"]
        if k not in merged:
            merged[k] = dict(r)
        else:
            m = merged[k]
            for f in ("uncovered", "automation", "open_claims"):
                if r[f] > m[f] or (f == "uncovered" and r[f] == m[f] and r["example"]):
                    m[f] = r[f]
                    if f == "uncovered": m["example"] = r["example"]
            if r.get("local"):
                for f in ("hook", "mode", "dirty", "unpushed", "pin"):
                    m[f] = r[f]
    rows = list(merged.values())
    now = dt.datetime.now().strftime("%Y-%m-%d %H:%M")
    md = [f"# GTP v1.8 audit - {now} [claude]", "", f"Roots: {', '.join(a.root)} · window: last {a.days} days · {len(rows)} clones", "",
          f"Hook on: {sum(r['hook']=='on' for r in rows)} · pinned v1.8: {sum(r['pin']=='v1.8' for r in rows)} · v1.7: {sum(r['pin']=='v1.7' for r in rows)} · clones with uncovered commits: {sum(r['uncovered']>0 for r in rows)} "
          f"({sum(r['uncovered'] for r in rows)} commits) · automation commits: {sum(r['automation'] for r in rows)} · open claims >12 h: {sum(r['open_claims'] for r in rows)} · dirty clones: {sum(r['dirty']>0 for r in rows)}", "",
          "| repo | pin | hook | mode | uncovered commits | automation commits | example | open claims | dirty | unpushed |", "|---|---|---|---|---|---|---|---|---|---|"]
    for r in sorted(rows, key=lambda r: -r["uncovered"]):
        md.append(f"| {r['repo']} | {r['pin']} | {r['hook']} | {r['mode']} | {r['uncovered']} | {r['automation']} | {r['example'].replace('|','/')} | {r['open_claims']} | {r['dirty']} | {r['unpushed']} |")
    pathlib.Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    pathlib.Path(a.out).write_text("\n".join(md) + "\n", encoding="utf-8")
    print("\n".join(md[:5]))
if __name__ == "__main__":
    main()
