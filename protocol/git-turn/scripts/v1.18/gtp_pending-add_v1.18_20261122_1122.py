#!/usr/bin/env python3
"""gtp_pending-add v001 - add items to the central pending register in ai-workspace-standards, without collisions.
[claude, git-protocol-improvement-lab T394, 2026-11-11; experiment for GTP v1.13; tracker themes T12 (S9, S12)]

Why: side findings were told only in chat (S9), and two pages wrote "v004" of the register at the same time (S12).
This command always pulls first, takes the NEXT free version number and the NEXT free P-id from the newest register,
writes a new register file + a SUPERSEDED note on the old one (nothing edited, nothing deleted), commits and pushes;
on a rejected push it moves its own files aside, pulls again and takes the next numbers. Never forces a push.

  python -I gtp_pending-add_<ver>.py --standards <clone> --ai claude --home "<owner/repo> T###" \
      --item "<one line>" [--item ...] [--where "<repo / file>"] [--waiting "<what it waits on>"]
Prints one line per item:  PENDING P016 v006 pending/<file>   (exit 0)
Exit codes: 0 done · 3 push failed 3 times · 5 git problem / no register found.
Tests only: env GTP_PENDING_TEST_NOW (ISO time), GTP_PENDING_TEST_BEFORE_PUSH (command run once before the first push).
"""
import argparse, datetime as dt, glob, os, re, shutil, subprocess, sys
from zoneinfo import ZoneInfo

VERSION = "gtp_pending-add v1.18"
try:
    TZ = ZoneInfo("Europe/London")
except Exception:  # GTP v1.13 (T394 11:25): a Python without tzdata (C:\Python314 on senbhu, -I) - the PC's own offset
    import datetime as _gtp_dt
    TZ = _gtp_dt.datetime.now().astimezone().tzinfo
REG = re.compile(r"^(?P<pre>[a-z0-9]+_[a-z0-9]+)_pending-work-register_v(?P<v>\d{3})_(?P<stamp>\d{8}_\d{4})\.md$")
_HOOK = []


class Stop(Exception):
    def __init__(self, code, msg):
        super().__init__(msg)
        self.code = code


def now():
    t = os.environ.get("GTP_PENDING_TEST_NOW")
    return dt.datetime.fromisoformat(t).astimezone(TZ) if t else dt.datetime.now(TZ)


def git(*a, check=True):
    r = subprocess.run([shutil.which("git") or "git", *a], capture_output=True, text=True, encoding="utf-8", errors="replace")
    if check and r.returncode:
        raise Stop(5, f"git {' '.join(a)} failed:\n{r.stdout}{r.stderr}")
    return r


def newest_register():
    regs = []
    for p in glob.glob("pending/*.md"):
        m = REG.match(os.path.basename(p))
        if m:
            regs.append((int(m.group("v")), p.replace("\\", "/"), m))
    if not regs:
        raise Stop(5, "no pending/*_pending-work-register_vNNN_*.md in this clone")
    return max(regs, key=lambda r: r[0])


def next_pid(text):
    ids = [int(x) for x in re.findall(r"^\| P(\d{3,4}) \|", text, re.M)]
    return (max(ids) if ids else 0) + 1


def build(old_path, old_v, m, items, a, t):
    old = open(old_path, encoding="utf-8").read().replace("\r\n", "\n").lstrip("﻿")
    first = next_pid(old)
    pids = [f"P{first + i:03d}" for i in range(len(items))]
    new_v = old_v + 1
    name = f"pending/{m.group('pre')}_pending-work-register_v{new_v:03d}_{t:%Y%m%d_%H%M}.md"
    rows = [f"| {pid} | {item} | {a.where or a.home} | {a.waiting} | {t:%Y-%m-%d} |" for pid, item in zip(pids, items)]
    lines = old.split("\n")
    last_row = max((i for i, l in enumerate(lines) if re.match(r"^\| P\d{3,4} \|", l)), default=None)
    if last_row is None:
        lines += ["", "| ID | Item | Home repo / file | Waiting on | Added |", "|---|---|---|---|---|"] + rows
    else:
        lines[last_row + 1:last_row + 1] = rows
    body = "\n".join(lines)
    i = body.find("**The one central place")
    keep = body[i:] if i >= 0 else body.split("\n", 1)[-1]
    rng = pids[0] if len(pids) == 1 else f"{pids[0]}-{pids[-1]}"
    head = (f"# Pending work register - v{new_v:03d} ({t:%Y-%m-%d %H:%M} London)\n\n"
            f"v{new_v:03d} by {a.ai} (home turn: {a.home}; written by {VERSION}): adds {rng}. "
            f"Supersedes v{old_v:03d} (`{os.path.basename(old_path)}`, kept unchanged).\n\n")
    note_path = f"pending/SUPERSEDED_{os.path.basename(old_path)}"
    note = (f"# SUPERSEDED\n\n`{os.path.basename(old_path)}` is superseded by `{os.path.basename(name)}` "
            f"({t:%Y-%m-%d %H:%M}, {a.ai}, home turn {a.home}; adds {rng}). v{old_v:03d} kept unchanged.\n")
    return name, head + keep.rstrip("\n") + "\n", note_path, note, pids, new_v


def wr(path, text):
    if os.path.exists(path):
        raise Stop(5, f"{path} already exists - not overwritten")
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:  # utf-8 without BOM
        f.write(text)


def push_ok():
    cmd = os.environ.get("GTP_PENDING_TEST_BEFORE_PUSH")
    if cmd and not _HOOK:
        _HOOK.append(1)
        # T394 11:10 incident: the child inherited this variable, ran the hook again, and so on - hundreds of python
        # processes in 90 s. The test command never sees the variable, and a depth guard stops any second level.
        if int(os.environ.get("GTP_PENDING_TEST_DEPTH", "0")) >= 1:
            raise Stop(5, "test before-push hook nested - refused (runaway guard)")
        env = {k: v for k, v in os.environ.items() if k != "GTP_PENDING_TEST_BEFORE_PUSH"}
        env["GTP_PENDING_TEST_DEPTH"] = "1"
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, env=env, timeout=60)
        if r.returncode:
            raise Stop(5, f"test before-push hook failed ({r.returncode}):\n{r.stdout}{r.stderr}")
    return git("push", "origin", "HEAD:main", check=False).returncode == 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog="gtp_pending-add")
    ap.add_argument("--standards", required=True)
    ap.add_argument("--ai", required=True)
    ap.add_argument("--home", required=True)
    ap.add_argument("--item", action="append", required=True)
    ap.add_argument("--where", default="")
    ap.add_argument("--waiting", default="its own page")
    ap.add_argument("--trailer", action="append", default=[])
    a = ap.parse_args(argv)
    items = [" ".join(i.split()).replace("|", "/") for i in a.item if i.strip()]
    if not items:
        print("[gtp_pending-add] STOP (5): no item text", file=sys.stderr)
        return 5
    here = os.getcwd()
    try:
        os.chdir(a.standards)
        for attempt in range(1, 4):
            git("pull", "--no-rebase", "--no-edit", "origin", "main")
            t = now()
            old_v, old_path, m = newest_register()
            name, text, note_path, note, pids, new_v = build(old_path, old_v, m, items, a, t)
            if glob.glob(f"pending/*_pending-work-register_v{new_v:03d}_*.md"):
                raise Stop(5, f"v{new_v:03d} already exists in this clone but is not the newest - check pending/ by hand")
            wr(name, text)
            files = [name]
            if not os.path.exists(note_path):
                wr(note_path, note)
                files.append(note_path)
            git("add", "--", *files)
            rng = pids[0] if len(pids) == 1 else pids[0] + "-" + pids[-1]
            msg = f"pending({a.ai}): {rng} from {a.home} (register v{new_v:03d})"
            git("commit", "-q", "-m", msg + "\n\nGTP-Home-Turn: " + a.home + ("\n" + "\n".join(a.trailer) if a.trailer else ""), "--", *files)
            if push_ok():
                break
            print(f"push rejected on try {attempt} - another page wrote the register; taking the next numbers", file=sys.stderr)
            git("reset", "-q", "--soft", "HEAD~1")
            git("restore", "-q", "--staged", "--", *files)
            for p in files:
                os.replace(p, p + f".rejected-try{attempt}")
        else:
            raise Stop(3, "push failed 3 times")
        for pid in pids:
            print(f"PENDING {pid} v{new_v:03d} {name}")
        return 0
    except Stop as e:
        print(f"[gtp_pending-add] STOP ({e.code}): {e}", file=sys.stderr)
        return e.code
    finally:
        os.chdir(here)


if __name__ == "__main__":
    sys.exit(main())
