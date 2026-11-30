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
Git Turn Protocol v1.8 - install / check the hooks in THIS clone. gtp_hook-install_v1.18_20261122_1122.py [claude]
v1.8 = v1.7 + installs .githooks/commit-msg (stamps GTP-Turn) next to .githooks/pre-push; both point to the v1.8 set. v1.7 text follows:
v1.7 = v1.6 + E1: writes '.githooks/* text eol=lf' to .gitattributes, compares the hook with CR stripped, honest commit message;
upgrades a v1.6 hook in place. v1.6 text follows:
Why: Git never clones hooks; each clone must be switched on (core.hooksPath). gtp_turn-claim_v1.6 calls this with --ensure at
the start of every turn, so a missing hook heals itself on any PC, for any AI - no one has to remember.
  --ensure            create .githooks/pre-push (+ .githooks/gtp-mode = warn if absent), set core.hooksPath=.githooks,
                      commit ONLY those files (no push - the turn's claim push carries it). Idempotent.
  --ensure --push     same, and push (standalone use).
  --mode block|warn   write .githooks/gtp-mode (a repo goes to block after a clean week; see GTP v1.8 rollout).
  --check             print the state, change nothing. Exit 0 installed, 2 not installed, 3 not pinned to v1.6.
Never overwrites another tool's hook: if core.hooksPath points elsewhere, or .git/hooks/pre-push is a real hook, it stops
and says so (exit 4) - a person decides. Never deletes anything."""
import argparse, pathlib, subprocess, sys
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
TOPEXE = ("git.exe", "git.bat", "git.cmd", "node.exe", "npm.cmd", "python.exe", "py.exe", "ssh.exe", "uv.exe", "code.cmd", "claude.exe", "where.exe", "cmd.exe", "powershell.exe")  # E-SW3 (v1.10)
HOOK = """#!/bin/sh
# Git Turn Protocol v1.18 pre-push hook - installed by gtp_hook-install_v1.18 (do not edit; a change is a new GTP version)
root="$(git rev-parse --show-toplevel)"
for py in python python3 py; do command -v "$py" >/dev/null 2>&1 && break; done
exec "$py" -X utf8 "$root/protocol/git-turn/scripts/v1.18/gtp_pre-push_v1.18_20261122_1122.py" --hook "$@"
"""
CMH = """#!/bin/sh
# Git Turn Protocol v1.18 commit-msg hook - installed by gtp_hook-install_v1.18 (do not edit; a change is a new GTP version)
root="$(git rev-parse --show-toplevel)"
for py in python python3 py; do command -v "$py" >/dev/null 2>&1 && break; done
exec "$py" -X utf8 "$root/protocol/git-turn/scripts/v1.18/gtp_commit-msg_v1.18_20261122_1122.py" "$@"
"""
def git(*a):
    r = subprocess.run([_GTP_EXE("git"), *a], capture_output=True, text=True, encoding="utf-8", errors="replace")
    return r.returncode, r.stdout.strip()

def commit_only(paths, msg, exec_paths):
    """v1.13 (S13): `git commit -- <paths>` takes the files from the working tree and drops the +x set in the index
    on Windows (core.fileMode=false), leaving a mode change staged. Build the commit in a temporary index instead,
    then reset the real index for these paths to the new HEAD: the bit is in the commit and nothing stays staged."""
    gd = git("rev-parse", "--git-dir")[1]
    tmp = _gtp_os.path.join(gd, "gtp-hook-install.index")
    env = dict(_gtp_os.environ, GIT_INDEX_FILE=tmp)
    run = lambda *a: subprocess.run([_GTP_EXE("git"), *a], env=env, capture_output=True, text=True)
    has_head = git("rev-parse", "-q", "--verify", "HEAD")[0] == 0
    if has_head:
        run("read-tree", "HEAD")
    run("add", "--", *paths)
    for p in exec_paths:
        run("update-index", "--chmod=+x", p)
    tree = run("write-tree").stdout.strip()
    args = ["commit-tree", tree, "-m", msg] + (["-p", git("rev-parse", "HEAD")[1]] if has_head else [])
    c = run(*args).stdout.strip()
    git("update-ref", "HEAD", c)
    git("reset", "-q", "--", *paths)
    try:
        _gtp_os.remove(tmp)
    except OSError:
        pass
    return c


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--ensure", action="store_true"); ap.add_argument("--push", action="store_true")
    ap.add_argument("--check", action="store_true"); ap.add_argument("--mode", choices=["warn", "block"]); a = ap.parse_args()
    rc, top = git("rev-parse", "--show-toplevel")
    if rc:
        print("hook-install: not a git repo"); return 5
    root = pathlib.Path(top)
    if not (root / "protocol/git-turn/scripts/v1.18/gtp_pre-push_v1.18_20261122_1122.py").exists():
        print("hook-install: this repo is not pinned to GTP v1.18 (no scripts/v1.18 set) - nothing done"); return 3
    top_exe = [n for n in TOPEXE if (root / n).is_file()]  # E-SW3 (v1.10): warn only, the install goes ahead
    if top_exe:
        print("hook-install: WARN executables at the repo top folder (CVE-2026-88066 risk):", ", ".join(top_exe))
    hp = git("config", "--get", "core.hooksPath")[1]
    hook, modef, cmh = root / ".githooks/pre-push", root / ".githooks/gtp-mode", root / ".githooks/commit-msg"
    legacy = root / ".git/hooks/pre-push"
    installed = hp == ".githooks" and hook.exists() and hook.read_bytes().replace(b"\r\n", b"\n") == HOOK.encode("utf-8") and cmh.exists() and cmh.read_bytes().replace(b"\r\n", b"\n") == CMH.encode("utf-8")
    state = f"core.hooksPath={hp or '(unset)'} hook={'ok' if hook.exists() else 'missing'} mode={modef.read_text().strip() if modef.exists() else '(none)'}"
    if a.check:
        print("hook-install:", "INSTALLED" if installed else "NOT INSTALLED", state); return 0 if installed else 2
    if hp and hp != ".githooks":
        print(f"hook-install: core.hooksPath already points to {hp!r} (another tool) - not changed; a person decides"); return 4
    if legacy.exists() and not hp:
        print("hook-install: .git/hooks/pre-push already exists (another hook) - not changed; a person decides"); return 4
    changed = []
    hook.parent.mkdir(exist_ok=True)
    if not hook.exists() or hook.read_bytes().replace(b"\r\n", b"\n") != HOOK.encode("utf-8"):
        hook.write_bytes(HOOK.encode("utf-8")); changed.append(".githooks/pre-push")
    if not cmh.exists() or cmh.read_bytes().replace(b"\r\n", b"\n") != CMH.encode("utf-8"):
        cmh.write_bytes(CMH.encode("utf-8")); changed.append(".githooks/commit-msg")
    want = a.mode or (modef.read_text().strip() if modef.exists() else "warn")
    if not modef.exists() or modef.read_text().strip() != want:
        modef.write_bytes((want + "\n").encode()); changed.append(".githooks/gtp-mode")
    ga = root / ".gitattributes"; line = ".githooks/* text eol=lf"
    gat = ga.read_text(encoding="utf-8") if ga.exists() else ""
    if line not in gat.splitlines():
        ga.write_bytes((gat + ("" if not gat or gat.endswith("\n") else "\n") + line + "\n").encode("utf-8")); changed.append(".gitattributes")
    if hp != ".githooks":
        git("config", "core.hooksPath", ".githooks")
    if changed:
        commit_only(changed, f"gtp(v1.18): hooks: {', '.join(changed)} (mode {want})",
                    [h for h in (".githooks/pre-push", ".githooks/commit-msg") if h in changed])
        if a.push:
            git("push", "-q")
    left = git("diff", "--cached", "--name-only", "--", ".githooks", ".gitattributes")[1]
    if left:
        print(f"hook-install: WARN still staged after install: {left} (S13) - commit it", file=sys.stderr)
    print("hook-install:", "INSTALLED" if not changed else "INSTALLED NOW", f"mode={want}", f"committed={changed or 'nothing'}")
    return 0

if __name__ == "__main__":
    sys.exit(main())
