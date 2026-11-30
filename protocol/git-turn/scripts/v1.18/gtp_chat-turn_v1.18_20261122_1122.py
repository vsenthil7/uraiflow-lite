#!/usr/bin/env python3
"""gtp_chat-turn v1.18 - start, step, stamp and close commands for a chat-page turn.
[GTP v1.18, 2026-11-22 11:22, claude, home lab T755: = v1.17 + E-18c the gtp_secret-scan beside this script is the one scanner, E-18d step/close hold only the files with a blocking hit (printed as HELD) and commit the clean ones]
[GTP v1.17, 2026-11-11 17:10, claude, home lab T405: = v1.16 + E-17a a scoped package is switched on only when the script its hook calls exists (Windows runs hooks without +x)]
[GTP v1.16, 2026-11-11 17:06, claude, home lab T405: = v1.15 + E-16b hooks follow the pin at every start (ensure_hooks), E-16c a lagging pin moves by itself (--no-move-pin holds it)]
[GTP v1.15, 2026-11-11 13:11, claude, home lab T404: = v1.14 + E-15a close stages its own --reply-file, E-15b <PC-TIME> = whole header, <PC-DATE>, <PC-HHMM>, never a doubled date, E-15c one Git Evidence block: hand-written blocks stripped, K8, block printed before the reply]
[GTP v1.14, 2026-11-11 12:05, claude, home lab T402: = v1.13 + E-14a helper files never hold a turn number, E-14b --include folders staged, E-14c reply printed on a failed push, E-14d <PC-TIME> in the reply filled from the PC clock]
[GTP v1.13, 2026-11-11 11:20, claude, home turn git-protocol-improvement-lab T394: = v1.12 + `step` (one call per step commit), `stamp` (file-name stamp from the PC clock), start --move-pin + set check + PC snapshot + day folders, close --also-touched (pointer records), --side-finding (pending register, K7), K6 BOM commit, K3 on the reply's first line and on new file names, standing-rules section, close PC snapshot]
[claude, git-protocol-improvement-lab T360, 2026-11-10; experiment for GTP v1.12; plan:
 docs/plans/gpil_claude_plan_chat-page-close-command_v002_20261110_2235.md]

Why: on a chat page (Claude app, ChatGPT, Gemini ...) there is no session log and no hook. The turn record was
written by hand, committed before the reply existed, and nothing checked it (handouts ats-page02, sdw, ajh of
2026-11-10: reply missing in 19 of 19 records, usage zero, user input written from a summary after compaction).

Run from the repo root (PC clone).

  START, the first action on a new message:
    python -I gtp_chat-turn_v1.18_20261122_1122.py start --ai claude --session <12+ chars> --topic "<topic>" \
        --input-file <file with the user's message, byte for byte> [--turn-class live|scheduled|interruption]
        [--arrived HH:MM] [--surface ".."] [--model ".."] [--page ".."] [--trailer ".."]...
    1. prints the PC clock; pulls (merge only, never rebase, never force)
    2. prints `Hook: LIVE|OFF` and `Pin: ...`
    3. claims the next free number: claims/YYYY/MM/DD/T###-<session>.claim  (commit 1, claim file only)
    4. stores the message unchanged: evidence/inputs/YYYY/MM/DD/T###_user-input_<stamp>.txt  (commit 2), pushes
       on a rejected push: undoes its own two unpushed commits, moves its files aside, pulls, takes the next number
    5. writes the turn record (not committed yet; `turn(...)` at close adds it) and prints its path and the T###

  CLOSE, after the reply is written to a file and BEFORE it is sent:
    python -I gtp_chat-turn_v1.18_20261122_1122.py close --turn T### --ai claude --reply-file <file> [--topic ".."]
        reply file tokens (v1.15): <PC-TIME> = the WHOLE header line value "Wed 11 Nov 2026, 13:09 London" (time only
        if the line already has a date), <PC-DATE> = "Wed 11 Nov 2026", <PC-HHMM> = "13:09", <GIT-EVIDENCE> = the block.
        Do not write a Git Evidence block yourself: close removes it and puts its own single block there.
        The reply file is staged by close when it lies inside the repo (v1.15).
        [--research ".."] [--gaps ".."] [--record <path>] [--include <path>]... [--trailer ".."]...
    1. reply -> the record's `## ASSISTANT RESPONSE` (no/empty reply file: exit 6; a different reply there: exit 7)
    2. checks -> FAIL lines (warn mode: reported, never blocking): C2-C5 (audit_turns.py words), K1 claim file,
       K2 USER INPUT = stored input, K3 a typed time ahead of the PC clock, K5 hook off.  NOTE lines: K4 other dirty files
    3. usage ESTIMATE (chars/4) -> usage/YYYY/MM/DD/*.csv + the record. Never reads a session log by itself
    4. log sweep: git-ignored files changed since the claim -> evidence/run-logs/YYYY/MM/DD/T###/*.txt
    5. any FAIL -> improvement/outbox/<repo>_<turn>_<stamp>.json (picked up by the improvement lab)
    6. timeline line, secret scan, ONE commit `turn(<ai>): T### <topic>`, push (merge on reject), ls-remote check
    7. prints the exact reply to send (Git Evidence block filled in) between two marker lines
    Safe to run twice: a turn already closed on origin/main only re-prints its reply.

Never deletes a tracked file, never forces a push, never rewrites pushed history, never overwrites a file.
Stages only this turn's own files (+ --include): several pages share one clone.
Exit codes: 0 done · 2 secret hit · 3 push failed · 4 verify failed · 5 git/record problem · 6 no reply file · 7 reply differs.
Tests only: env GTP_CHAT_TEST_NOW (ISO time), GTP_CHAT_TEST_BEFORE_PUSH (command run once before the first push).
"""
import argparse, csv, datetime as dt, glob, json, os, re, shutil, subprocess, sys
from zoneinfo import ZoneInfo

VERSION = "gtp_chat-turn v1.18"
try:
    TZ = ZoneInfo("Europe/London")
except Exception:  # GTP v1.13 (T394 11:25): a Python without tzdata (C:\Python314 on senbhu, python -I) - the PC's own offset
    import datetime as _gtp_dt
    TZ = _gtp_dt.datetime.now().astimezone().tzinfo
DEFAULTS = {"records_root": "turns", "claims_root": "claims", "prefix": "T", "width": 3,
            "timeline": "index/timeline.md", "usage_dir": "usage", "secret_scan": "scripts/secret_scan.py",
            "project": ""}
PENDING = ("", "<REPLY-PENDING>", "<exact reply as sent>")
SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv", ".pytest_cache", ".mypy_cache", "htmlcov"}
SKIP_EXT = {".pyc", ".pyo", ".pem", ".key", ".pfx", ".p12"}
MAX_SWEEP = 5 * 1024 * 1024
_HOOK_RAN = []


class Stop(Exception):
    def __init__(self, code, msg):
        super().__init__(msg)
        self.code = code


def clock():
    t = os.environ.get("GTP_CHAT_TEST_NOW")
    return dt.datetime.fromisoformat(t).astimezone(TZ) if t else dt.datetime.now(TZ)


def git(*a, check=True):
    r = subprocess.run([shutil.which("git") or "git", *a], capture_output=True, text=True, encoding="utf-8",
                       errors="replace")
    if check and r.returncode:
        raise Stop(5, f"git {' '.join(a)} failed:\n{r.stdout}{r.stderr}")
    return r


def out(*a):
    return git(*a).stdout.strip()


def say(msg):
    print(msg, flush=True)


def load_cfg():
    cfg = dict(DEFAULTS)
    if os.path.exists(".turn_close.json"):
        with open(".turn_close.json", encoding="utf-8") as f:
            cfg.update({k: v for k, v in json.load(f).items() if k in DEFAULTS})
    return cfg


def repo_name():
    url = git("remote", "get-url", "origin", check=False).stdout.strip()
    m = re.search(r"[:/]([^/:]+/[^/]+?)(?:\.git)?/?$", url.replace("\\", "/"))
    return m.group(1) if m else os.path.basename(os.getcwd())


def read(path):
    with open(path, encoding="utf-8", newline="") as f:
        return f.read().replace("\r\n", "\n")


def write(path, text):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


def fence(text):
    runs = re.findall(r"`+", text)
    n = max([3] + [len(x) for x in runs]) + 1
    return "`" * n


def section(md, name):
    """(start, end, body) of `## name...` up to the next `## ` heading that is outside a code fence, or None."""
    m = re.search(r"^## " + re.escape(name) + r"[^\n]*\n", md, re.M)
    if not m:
        return None
    pos, open_fence = m.end(), None
    for line in md[m.end():].splitlines(keepends=True):
        f = re.match(r"(`{3,})", line)
        if f and open_fence is None:
            open_fence = f.group(1)
        elif f and line.strip() == open_fence:
            open_fence = None
        elif open_fence is None and line.startswith("## "):
            break
        pos += len(line)
    return m.start(), pos, md[m.end():pos]


def fenced(body):
    m = re.search(r"^(`{3,})[^\n]*\n(.*?)\n?^\1[ \t]*$", body, re.S | re.M)
    return m.group(2) if m else None


def norm(text):
    return "\n".join(l.rstrip() for l in text.replace("\r\n", "\n").strip().split("\n"))


def numbers_on_remote(cfg):
    idre = re.compile(rf"^(?:RETRO-)?{re.escape(cfg['prefix'])}(\d+)-")
    found = {}
    for root in (cfg["records_root"], cfg["claims_root"]):
        for n in git("ls-tree", "-r", "--name-only", "origin/main", root, check=False).stdout.splitlines():
            m = idre.match(os.path.basename(n))
            if m and not re.search(r"-usage-|usage-measured", os.path.basename(n)):  # v1.14 E-14a
                found.setdefault(int(m.group(1)), []).append(n)
    return found


def hook_state():
    hp = git("config", "core.hooksPath", check=False).stdout.strip()
    gd = git("rev-parse", "--git-dir", check=False).stdout.strip()
    for d in ([hp] if hp else []) + [os.path.join(gd, "hooks")]:
        if os.path.isfile(os.path.join(d, "pre-push")):
            return "LIVE"
    return "OFF"


def _newest_set(folder):
    vs = []
    for d in glob.glob(os.path.join(folder, "v*")):
        m = re.fullmatch(r"v(\d+)\.(\d+)", os.path.basename(d))
        if m and os.path.isdir(d):
            vs.append((int(m.group(1)), int(m.group(2))))
    return max(vs) if vs else None


def pin_state(standards=None):
    mine = _newest_set(os.path.join("protocol", "git-turn", "scripts"))
    std = _newest_set(os.path.join(standards or os.path.join("..", "ai-workspace-standards"),
                                   "protocol", "git-turn", "scripts"))
    v = lambda t: f"v{t[0]}.{t[1]}"
    if not mine or not std:
        return f"unknown (repo {v(mine) if mine else 'no set'}, standards {v(std) if std else 'not found'})"
    return f"current ({v(mine)})" if mine >= std else f"lags (repo {v(mine)}, standards {v(std)})"


def before_push():
    cmd = os.environ.get("GTP_CHAT_TEST_BEFORE_PUSH")
    if cmd and not _HOOK_RAN:
        _HOOK_RAN.append(1)
        subprocess.run(cmd, shell=True, check=True, capture_output=True)


def push_verified():
    """True when pushed and origin/main == HEAD. False when the push was rejected."""
    before_push()
    if git("push", "origin", "HEAD:main", check=False).returncode:
        return False
    git("fetch", "origin", "main")
    if out("ls-remote", "origin", "main").split()[0] != out("rev-parse", "HEAD"):
        raise Stop(4, "pushed, but ls-remote does not match the local head")
    return True


def pull_merge():
    r = git("pull", "--no-rebase", "--no-edit", "origin", "main", check=False)
    if r.returncode:
        raise Stop(5, f"pull failed - conflict left for a human, nothing overwritten:\n{r.stdout}{r.stderr}")
    git("fetch", "origin", "main")


def commit(msg, trailers, paths):
    body = msg + ("\n\n" + "\n".join(trailers) if trailers else "")
    git("commit", "-q", "-m", body, "--", *paths)
    return out("rev-parse", "HEAD")


RECORD = """# {tid} - {now:%Y-%m-%d %H:%M} Europe/London - {topic}

## Metadata
- AI: {ai}
- Repo: {repo} - branch main
- AI / surface / model: {ai} - {surface} - {model}
- Session / page: {session}{page}
- Protocol: Git Turn Protocol v1.18 ({version})
- Read at: {read_at}
- Turn class: {turn_class}
- Started (PC clock): {now:%Y-%m-%d %H:%M:%S} Europe/London{arrived}
- Hook: {hook} - Pin: {pin}
- User input fidelity: VERBATIM (copied by the start command from `{input_path}`)
- Assistant response fidelity: PENDING (the close command writes the reply here before the commit)

## USER INPUT

{fi}
{user_input}
{fi}

## INTERPRETATION

## DECISION

## ACTIONS / RESULTS
- {now:%H:%M:%S} start command: pull, claim {tid} (commit {claim_sha}), user input stored (commit {input_sha}), pushed

## EPISTEMIC NOTE

## SIDE FINDINGS -> pending P###

## USAGE (PENDING - filled by the close command)

## ASSISTANT RESPONSE

````
<REPLY-PENDING>
````

## STATE CHANGE

## NEXT / RETURN POINT
"""


def cmd_start(a):
    now = clock()
    say(f"PC clock: {now:%Y-%m-%d %H:%M:%S} Europe/London")
    if not re.fullmatch(r"[A-Za-z0-9_]{12,40}", a.session):
        raise Stop(5, "session must be 12-40 letters, digits or _ (7 characters collided on 2026-11-10)")
    if "\n" in a.topic:
        raise Stop(5, "topic must be one line")
    if not os.path.isfile(a.input_file) or os.path.getsize(a.input_file) == 0:
        raise Stop(6, f"no user input file: {a.input_file} - nothing claimed")
    late = ""
    if a.arrived:
        h, m = map(int, a.arrived.split(":"))
        mins = max(0, int((now - now.replace(hour=h, minute=m, second=0, microsecond=0)).total_seconds() // 60))
        late = f"\n- Message arrived: {a.arrived} - claim late by {mins} min"
    cfg = load_cfg()
    pull_merge()
    hook, pin = hook_state(), pin_state(a.standards)
    say(f"Hook: {hook}")
    say(f"Pin: {pin}")
    std_root = a.standards or os.path.join("..", "ai-workspace-standards")
    own = VERSION.split()[-1]
    newest = _newest_set(os.path.join(std_root, "protocol", "git-turn", "scripts"))
    nv = f"v{newest[0]}.{newest[1]}" if newest else "not found"
    say(f"Set: {own} ({os.path.basename(__file__)}) - newest in standards: {nv}")
    if newest and tuple(int(x) for x in own.lstrip("v").split(".")) < newest:
        say(f"WARN set: a newer GTP set {nv} exists - the handover named an old one (A2); use "
            f"{std_root}/protocol/git-turn/scripts/{nv}/gtp_chat-turn_*.py")
    if not a.no_move_pin and pin.startswith("lags") and newest:  # v1.16 E-16c: no flag needed
        say(move_pin(std_root, nv, a))
        pin = pin_state(a.standards)
    say(ensure_hooks())  # v1.16 E-16b: hooks follow the pin, every start, warn mode
    slug = re.sub(r"[^a-z0-9]+", "-", a.topic.lower()).strip("-")[:60] or "turn"
    for attempt in range(1, 6):
        found = numbers_on_remote(cfg)
        tid = f"{cfg['prefix']}{(max(found) if found else 0) + 1:0{cfg['width']}d}"
        claim = f"{cfg['claims_root']}/{now:%Y/%m/%d}/{tid}-{a.session}.claim"
        inp = f"evidence/inputs/{now:%Y/%m/%d}/{tid}_user-input_{now:%Y%m%d_%H%M}.txt"
        read_at = out("rev-parse", "--short", "origin/main")
        utc = now.astimezone(dt.timezone.utc)
        write(claim, f"turn: {tid}\nai: {a.ai}\nsession: {a.session}\ntopic: {a.topic}\n"
                     f"claimed: {now:%Y-%m-%d %H:%M} Europe/London ({utc:%Y-%m-%dT%H:%M:%SZ})\n"
                     f"read_at: {read_at}\nturn_class: {a.turn_class}\narrived: {a.arrived or '-'}\n"
                     f"method: {VERSION}\n")
        os.makedirs(os.path.dirname(inp), exist_ok=True)
        shutil.copyfile(a.input_file, inp)
        git("add", "--", claim)
        c1 = commit(f"claim({a.ai}): {tid} {a.topic}", a.trailer, [claim])
        git("add", "--", inp)
        c2 = commit(f"gtp({a.ai}): {tid} user input stored unchanged at turn start", [f"GTP-Turn: {tid}"] + a.trailer, [inp])
        if push_verified():
            break
        say(f"push rejected on try {attempt} (another page pushed first) - taking the next number")
        git("reset", "-q", "--soft", "HEAD~2")
        git("restore", "-q", "--staged", "--", claim, inp)
        for p in (claim, inp):
            os.replace(p, p + f".rejected-try{attempt}")
        pull_merge()
    else:
        raise Stop(3, "push failed 5 times")
    try:
        with open(os.path.join(out("rev-parse", "--git-dir"), "gtp-active-turn"), "w", encoding="utf-8") as f:
            json.dump({"turn": tid, "claimed_at": now.isoformat(), "session": a.session, "ai": a.ai}, f)
    except OSError as e:  # pragma: no cover - local convenience file only
        say(f"gtp-active-turn not written: {e}")
    user_input = read(inp)
    rec = f"{cfg['records_root']}/{now:%Y/%m/%d}/{tid}-{now:%H%M}-{slug}.md"
    write(rec, RECORD.format(tid=tid, now=now, topic=a.topic, ai=a.ai, repo=repo_name(), surface=a.surface,
                             model=a.model, session=a.session, page=f" - {a.page}" if a.page else "",
                             version=VERSION, read_at=read_at, turn_class=a.turn_class, arrived=late, hook=hook,
                             pin=pin, input_path=inp, fi=fence(user_input), user_input=user_input.rstrip("\n"),
                             claim_sha=c1[:8], input_sha=c2[:8]))
    for d in (f"evidence/replies/{now:%Y/%m/%d}", f"evidence/run-logs/{now:%Y/%m/%d}/{tid}"):
        os.makedirs(d, exist_ok=True)
    snap = pc_snapshot(f"evidence/run-logs/{now:%Y/%m/%d}/{tid}/pc-snapshot_start_{now:%Y%m%d_%H%M%S}.txt")
    say(f"Claim: {claim}")
    say(f"Input: {inp}")
    say(f"Record: {rec}")
    say(f"Snapshot: {snap}")
    say(f"STAMP={now:%Y%m%d_%H%M}")
    say(f"Reply file: evidence/replies/{now:%Y/%m/%d}/{tid}_reply_<STAMP from `stamp`>.md")
    say(tid)
    return 0


def find_record(cfg, turn, given):
    if given:
        rec = given.replace("\\", "/")
        if not os.path.isfile(rec):
            raise Stop(5, f"record not found: {rec}")
        return rec
    hits = sorted(p.replace("\\", "/") for p in glob.glob(f"{cfg['records_root']}/*/*/*/{turn}-*.md"))
    hits = [h for h in hits if not re.search(r"_(repair|inputrepair|responserepair)", h)]
    if len(hits) != 1:
        raise Stop(5, f"need exactly one record for {turn}, found {len(hits)}: {hits} - use --record")
    return hits[0]


def set_section(md, name, heading, body, before=None):
    """Replace section `name` with heading+body, or add it (before section `before`, else at the end)."""
    block = f"{heading}\n\n{body.rstrip()}\n\n"
    s = section(md, name)
    if s:
        return md[:s[0]] + block + md[s[1]:]
    b = section(md, before) if before else None
    if b:
        return md[:b[0]] + block + md[b[0]:]
    return md.rstrip("\n") + "\n\n" + block


def typed_times_ahead(text, now, header_lines=3):
    """Stamps in `text` that lie more than 60 s after `now`: YYYY-MM-DD HH:MM, _YYYYMMDD_HHMM, and bare HH:MM in the first lines."""
    bad, limit = [], now + dt.timedelta(seconds=60)

    def chk(label, y, mo, d, h, mi):
        try:
            t = dt.datetime(int(y), int(mo), int(d), int(h), int(mi), tzinfo=TZ)
        except ValueError:
            return
        if t > limit:
            bad.append(label)
    for m in re.finditer(r"\b(20\d\d)-(\d\d)-(\d\d)[ T](\d\d):(\d\d)", text):
        chk(m.group(0), *m.groups())
    for m in re.finditer(r"_(20\d\d)(\d\d)(\d\d)_(\d\d)(\d\d)(?!\d)", text):
        chk(m.group(0), *m.groups())
    for line in text.split("\n")[:header_lines]:
        for m in re.finditer(r"(?<![\d:_-])([01]\d|2[0-3]):([0-5]\d)(?![\d])", line):
            chk(m.group(0), now.year, now.month, now.day, *m.groups())
    return sorted(set(bad))


def claim_time(cfg, turn):
    hits = sorted(glob.glob(f"{cfg['claims_root']}/**/{turn}-*.claim", recursive=True))
    if not hits:
        return None, None
    m = re.search(r"\((\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)Z\)", read(hits[0]))
    t = dt.datetime.fromisoformat(m.group(1)).replace(tzinfo=dt.timezone.utc) if m else None
    return hits[0].replace("\\", "/"), t


def sweep(turn, since, now):
    """Copy git-ignored files changed since the claim into evidence/run-logs as .txt. Returns (copied, skipped)."""
    copied, skipped = [], []
    dest_root = f"evidence/run-logs/{now:%Y/%m/%d}/{turn}"
    for rel in git("ls-files", "--others", "--ignored", "--exclude-standard", check=False).stdout.splitlines():
        rel = rel.strip().strip('"')
        parts = rel.split("/")
        base = parts[-1].lower()
        if not rel or SKIP_DIRS & set(parts) or rel.startswith("evidence/run-logs/") or not os.path.isfile(rel):
            continue
        if os.path.splitext(base)[1] in SKIP_EXT or ".rejected-try" in base:
            continue
        if dt.datetime.fromtimestamp(os.path.getmtime(rel), dt.timezone.utc) < since:
            continue
        if base.startswith(".env") or re.search(r"secret|credential|password|token", base):
            skipped.append(f"{rel} (name looks like a secret file)")
            continue
        if os.path.getsize(rel) > MAX_SWEEP:
            skipped.append(f"{rel} (over 5 MB)")
            continue
        with open(rel, "rb") as f:
            data = f.read()
        if b"\0" in data[:8192]:
            skipped.append(f"{rel} (binary)")
            continue
        dest, n = f"{dest_root}/{rel.replace('/', '__')}.txt", 1
        while os.path.exists(dest):
            with open(dest, "rb") as f:
                if f.read() == data:
                    break
            n += 1
            dest = f"{dest_root}/{rel.replace('/', '__')}_{n}.txt"
        else:
            os.makedirs(dest_root, exist_ok=True)
            with open(dest, "wb") as f:
                f.write(data)
            copied.append(dest)
    return copied, skipped


def evidence(repo, turn, read_at, sha, verified, usage, research, gaps, checks):
    return "\n".join(["Git Evidence", f"- Repo: {repo} · main", f"- Turn: {turn} · Read at: {read_at}",
                      f"- Commit: {sha}", f"- Verified: {verified}", f"- Usage: {usage}",
                      f"- Research: {research}", f"- Gaps: {gaps}", f"- Checks: {checks}"])


def cmd_close(a):
    now = clock()
    say(f"PC clock: {now:%Y-%m-%d %H:%M:%S} Europe/London")
    cfg = load_cfg()
    turn = a.turn
    rec = find_record(cfg, turn, a.record)
    gitdir = out("rev-parse", "--git-dir")
    send = os.path.join(gitdir, "gtp-chat", f"{turn}_reply-to-send.md")
    git("fetch", "origin", "main", check=False)
    done = git("log", "origin/main", "--format=%h %s", "--diff-filter=A", "--", rec, check=False).stdout.strip()
    if done:
        say(f"{turn} is already closed on origin/main ({done.splitlines()[0]}) - nothing committed")
        if os.path.isfile(send):
            say("=====REPLY-TO-SEND=====")
            say(read(send))
            say("=====END-REPLY=====")
        return 0
    if not a.reply_file or not os.path.isfile(a.reply_file) or not read(a.reply_file).strip():
        raise Stop(6, f"no reply file (or it is empty): {a.reply_file} - nothing committed")
    reply = read(a.reply_file).strip("\n")
    reply = fill_pc_tokens(reply, now)  # v1.14 E-14d + v1.15 E-15b: never a typed time, never a doubled date
    reply = strip_evidence(reply)  # v1.15 E-15c: a hand-written Git Evidence block becomes <GIT-EVIDENCE>
    if "<GIT-EVIDENCE>" not in reply:
        reply += "\n\n<GIT-EVIDENCE>"
    md = read(rec)
    fails, notes = [], []

    # 1. reply into the record, before any commit
    cur = section(md, "ASSISTANT RESPONSE")
    old = fenced(cur[2]) if cur else None
    if old is not None and old.strip() not in PENDING and norm(old) != norm(reply):
        raise Stop(7, f"{rec} already holds a different reply - not overwritten, nothing committed")
    title = re.match(r"# .*? - .*? - (.+)", md.split("\n", 1)[0])
    topic = a.topic or (title.group(1).strip() if title else turn)

    # 2. checks (warn mode)
    read_at = re.search(r"^- Read at: (\w+)", md, re.M)
    if not read_at:
        fails.append(("C2", "record Metadata has no `- Read at:` line"))
    if not section(md, "USER INPUT") or "User input fidelity:" not in md:
        fails.append(("C3", "record has no `## USER INPUT` section or no `User input fidelity:` line"))
    if "Assistant response fidelity:" not in md:
        fails.append(("C4", "record has no `Assistant response fidelity:` line"))
    act = section(md, "ACTIONS / RESULTS")
    if not act or not re.sub(r"[\s-]", "", act[2]):
        fails.append(("C5", "record has no `## ACTIONS / RESULTS` section, or it is empty"))
    claim, since = claim_time(cfg, turn)
    if not claim:
        fails.append(("K1", f"no claim file for {turn} under {cfg['claims_root']}/"))
    ui = section(md, "USER INPUT")
    user_input = (fenced(ui[2]) if ui and fenced(ui[2]) is not None else (ui[2].strip() if ui else ""))
    stored = sorted(glob.glob(f"evidence/inputs/**/{turn}_user-input_*.txt", recursive=True))
    if stored:
        want = read(stored[0])
        if norm(want) != norm(user_input):
            fails.append(("K2", f"USER INPUT in the record ({len(norm(user_input)):,} chars) differs from the "
                                f"stored message {stored[0].replace(chr(92), '/')} ({len(norm(want)):,} chars)"))
    else:
        notes.append("K2 not checked: no stored input file for this turn (turn was not started with the start command)")
    other = md[:ui[0]] + md[ui[1]:] if ui else md
    # v1.13: bare HH:MM only in the reply's first line (H6); stamps in new file names count too (A7, G4)
    ahead = typed_times_ahead(reply, now, header_lines=1) + typed_times_ahead(other, now, header_lines=0) + \
        typed_times_ahead(" ".join(p.replace("\\", "/") for p in a.include), now, header_lines=0)
    if ahead:
        fails.append(("K3", f"typed time ahead of the PC clock {now:%Y-%m-%d %H:%M:%S}: {', '.join(sorted(set(ahead)))}"))
    if hook_state() == "OFF":
        fails.append(("K5", "git hooks are not installed in this clone (core.hooksPath empty, no pre-push hook)"))
    boms = bom_commits(turn, since) if since else []
    if boms:
        fails.append(("K6", f"commit message starts with a UTF-8 BOM: {', '.join(boms)} (S4)"))
    side = []
    for item in a.side_finding:
        tool = pending_tool()
        r = subprocess.run([sys.executable, "-I", tool, "--standards", a.standards or os.path.join("..", "ai-workspace-standards"),
                            "--ai", a.ai, "--home", f"{repo_name()} {turn}", "--item", item, "--where", f"{repo_name()} `{rec}`"],
                           capture_output=True, text=True, timeout=180) if tool else None
        m = re.search(r"PENDING (P\d+) (v\d+) (\S+)", r.stdout) if r else None
        if m:
            side.append(f"- {m.group(1)} ({m.group(2)}, `{m.group(3)}`): {item}")
        else:
            side.append(f"- NOT REGISTERED: {item}")
            fails.append(("K7", f"side finding not registered in pending/: {item[:60]} "
                                f"({((r.stderr or r.stdout) if r else 'gtp_pending-add not in this set').strip()[-200:]})"))
    if side:
        md = set_section(md, "SIDE FINDINGS", "## SIDE FINDINGS -> pending P###", "\n".join(side), before="USAGE")
    else:
        sf = section(md, "SIDE FINDINGS")
        if sf and re.search(r"^- (?!P\d{3})", sf[2], re.M):
            fails.append(("K7", "SIDE FINDINGS has lines without a P-id - use close --side-finding"))

    # 3. usage estimate
    project = cfg["project"] or os.path.basename(repo_name())
    usage_csv = f"{cfg['usage_dir']}/{now:%Y/%m/%d}/{project}_{a.ai}_usage_estimate-{turn}_{now:%Y%m%d_%H%M}.csv"
    pc, rc = len(user_input), len(reply)
    os.makedirs(os.path.dirname(usage_csv), exist_ok=True)
    with open(usage_csv, "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(["turn", "label", "prompt_chars", "reply_chars", "est_prompt_tokens", "est_reply_tokens", "method"])
        w.writerow([turn, "ESTIMATE", pc, rc, pc // 4, rc // 4, "visible text only, chars/4, lower bound"])
    usage_line = f"ESTIMATE {pc // 4:,} prompt + {rc // 4:,} reply tokens (visible text, chars/4, lower bound) · {usage_csv}"
    md = set_section(md, "USAGE", "## USAGE (ESTIMATE - chat surface exposes no token counts; visible prompt and "
                     "reply text only, chars/4, lower bound; real usage is higher)",
                     "| prompt chars | reply chars | est. prompt tokens | est. reply tokens | file |\n|---|---|---|---|---|\n"
                     f"| {pc:,} | {rc:,} | {pc // 4:,} | {rc // 4:,} | `{usage_csv}` |", before="ASSISTANT RESPONSE")

    # 4. log sweep
    swept, skipped = sweep(turn, since, now) if since else ([], [])
    if not since:
        notes.append("log sweep not run: no claim time for this turn")
    notes += [f"not swept: {s}" for s in skipped]
    snap = pc_snapshot(f"evidence/run-logs/{now:%Y/%m/%d}/{turn}/pc-snapshot_close_{now:%Y%m%d_%H%M%S}.txt")
    runlogs = sorted(p.replace("\\", "/") for p in glob.glob(f"evidence/run-logs/*/*/*/{turn}/*") if os.path.isfile(p))
    starts = [p for p in runlogs if "pc-snapshot_start" in p]
    cmdlog = [p for p in runlogs if p.endswith("commands.txt")]
    htmls = [p.replace("\\", "/") for p in a.include if p.lower().endswith(".html")]
    md_ok = all(os.path.exists(os.path.splitext(h)[0] + ".md") for h in htmls)
    rules = ["- PC date-time after each commit in chat: YES (step and close print it; close adds it to Checks)",
             f"- PC performance before/after: {'YES' if starts else 'NO (no start snapshot - turn not started with v1.13)'} - close snapshot `{snap}`",
             f"- Command log: {('YES `' + cmdlog[0] + '`') if cmdlog else 'NO (no step --ran this turn)'}",
             f"- HTML from MD: {'n/a (no .html in this turn)' if not htmls else ('YES' if md_ok else 'NO - an .html without its .md beside it')}"]
    md = set_section(md, "STANDING RULES", "## STANDING RULES (close check, v1.13)", "\n".join(rules), before="ASSISTANT RESPONSE")
    notes += [r[2:] for r in rules if ": NO" in r]

    left, nph = evidence_blocks(reply), reply.count("<GIT-EVIDENCE>")  # v1.15 E-15c K8: one block in what is sent
    if left or nph != 1:
        fails.append(("K8", f"reply would hold {len(left) + nph} Git Evidence block(s) ({len(left)} left by hand, "
                            f"{nph} placeholder(s)) - want exactly one, from close"))
    # 5. miss file
    miss = None
    if fails:
        miss = f"improvement/outbox/{os.path.basename(repo_name())}_{turn}_{now:%Y%m%d_%H%M%S}.json"
        write(miss, json.dumps({"schema": "gtp-miss v001", "repo": repo_name(), "turn": turn, "ai": a.ai,
                                "written": now.isoformat(), "command": VERSION, "record": rec,
                                "fails": [{"check": c, "found": t} for c, t in fails]}, indent=1) + "\n")
    checks = (f"{len(fails)} FAIL ({', '.join(c for c, _ in fails)}) -> {miss}" if fails else "PASS") + \
             (f" · swept {len(swept)} log file(s)" if swept else "") + f" · PC clock {now:%Y-%m-%d %H:%M:%S}" + \
             (f" · also touched {len(a.also_touched)} repo(s): pointer records after this commit" if a.also_touched else "")

    # reply + evidence into the record
    block = evidence(repo_name(), turn, read_at.group(1) if read_at else "unknown", "<THIS-COMMIT>",
                     "ls-remote main = local head", usage_line, a.research, a.gaps, checks)
    reply = reply.replace("<GIT-EVIDENCE>", block)
    fr = fence(reply)
    md = set_section(md, "ASSISTANT RESPONSE", "## ASSISTANT RESPONSE", f"{fr}\n{reply}\n{fr}", before="STATE CHANGE")
    fid = ("- Assistant response fidelity: VERBATIM (written into this record by the close command from the reply "
           f"file at {now:%H:%M:%S}, before the commit; sent unchanged; only `<THIS-COMMIT>` -> short SHA)")
    md = re.sub(r"^- Assistant response fidelity:.*$", lambda _m: fid, md, count=1, flags=re.M)
    if "- Closed (PC clock):" not in md:
        m = re.search(r"^- Assistant response fidelity:.*$", md, re.M) or re.search(r"^## Metadata[^\n]*$", md, re.M)
        if m:
            md = md[:m.end()] + f"\n- Closed (PC clock): {now:%Y-%m-%d %H:%M:%S} Europe/London" + md[m.end():]
    write(rec, md)

    # 6. timeline, secret scan, one commit, push, verify
    files = [rec, usage_csv, *swept, *runlogs, *([miss] if miss else []), *expand_includes(a.include)]
    rf_rel = os.path.relpath(os.path.abspath(a.reply_file)).replace("\\", "/")  # v1.15 E-15a: stage the reply file
    if not rf_rel.startswith("../") and rf_rel not in files:
        files.append(rf_rel)
    tl = cfg["timeline"]
    if os.path.isfile(tl) and os.path.basename(rec) not in read(tl):
        with open(tl, "a", encoding="utf-8", newline="\n") as f:
            f.write(f"- {now:%Y-%m-%d %H:%M} — {turn} [{a.ai}, {turn}] — {a.summary or topic} — `{rec}`\n")
        files.append(tl)
    # K4 other dirty files (note only: other pages share this clone)
    own = set(files)
    dirty = [l[3:].strip().strip('"') for l in git("status", "--porcelain", check=False).stdout.splitlines()]
    dirty = [d for d in dirty if d not in own and not any(o.startswith(d) for o in own)]
    if dirty:
        notes.append(f"K4 {len(dirty)} other changed file(s) in this clone left alone: " + ", ".join(dirty[:10]))
    for l in [f"FAIL {c}: {t}" for c, t in fails] + [f"NOTE {x}" for x in notes]:
        say(l)
    git("add", "--", *files)
    keep, held = scan_hold(cfg, files, must=(rec,))  # v1.18 E-18d: the record must be clean; other hit files are held
    sha = commit_list(f"turn({a.ai}): {turn} {topic}", [f"GTP-Turn: {turn}"] + a.trailer, keep)
    try:
        for attempt in range(1, 4):
            if push_verified():
                break
            say(f"push rejected on try {attempt} - merging origin/main, then pushing again")
            pull_merge()
        else:
            raise Stop(3, "push failed 3 times - commit kept locally, not forced")
    except Stop:  # v1.14 E-14c: the record is committed - still give the page its reply and evidence
        pend = reply.replace("<THIS-COMMIT>", sha[:7] + " (LOCAL ONLY - push pending)").replace(
            "ls-remote main = local head", "NO - push pending (see the STOP line); run close again after the merge", 1)
        say("=====REPLY-TO-SEND=====")
        say(pend)
        say("=====END-REPLY=====")
        raise
    for p in a.also_touched:
        say("Also touched: " + pointer_record(p, a, repo_name(), turn, sha[:7], rec, since or (now - dt.timedelta(hours=2)), now))
    short = sha[:7]
    final = reply.replace("<THIS-COMMIT>", short).replace("ls-remote main = local head",
                                                            f"ls-remote main = local head ({out('rev-parse', '--short=7', 'HEAD')})", 1)
    os.makedirs(os.path.dirname(send), exist_ok=True)
    write(send, final + "\n")
    say(f"Closed {turn}: commit {short}, pushed, verified. PC clock {clock():%Y-%m-%d %H:%M:%S}")
    say(f"Reply to send (also in this file): {send}")  # v1.15 E-15c: read it if this output is cut off
    say("=====GIT-EVIDENCE=====")  # v1.15 E-15c: the full block on its own, before the long reply
    say(block.replace("<THIS-COMMIT>", short).replace("ls-remote main = local head", f"ls-remote main = local head ({short})", 1))
    say("=====END-GIT-EVIDENCE=====")
    say("=====REPLY-TO-SEND=====")
    say(final)
    say("=====END-REPLY=====")
    return 0


# ---------------- v1.13 helpers ----------------
def pc_snapshot(path):
    """T7: free RAM, CPU load, python process count, top 15 processes -> path. Never raises."""
    if os.environ.get("GTP_CHAT_TEST_NO_SNAPSHOT"):
        write(path, "snapshot skipped (test)\n")
        return path
    try:
        if os.name == "nt":
            ps = ("$o=Get-CimInstance Win32_OperatingSystem; 'free_mb=' + [int]($o.FreePhysicalMemory/1024) + ' total_mb=' + "
                  "[int]($o.TotalVisibleMemorySize/1024); 'cpu_load_pct=' + (Get-CimInstance Win32_Processor | Measure-Object "
                  "LoadPercentage -Average).Average; 'python_processes=' + @(Get-Process python -ErrorAction SilentlyContinue).Count; "
                  "Get-Process | Sort-Object WS -Descending | Select-Object -First 15 Name,Id,@{n='ws_mb';e={[int]($_.WS/1MB)}},"
                  "StartTime | Format-Table -AutoSize | Out-String -Width 160")
            r = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True, timeout=40)
            text = r.stdout + r.stderr
        else:
            with open("/proc/meminfo") as f:
                text = f.read()[:300]
            with open("/proc/loadavg") as f:
                text += "loadavg " + f.read()
            text += subprocess.run(["ps", "aux", "--sort=-rss"], capture_output=True, text=True, timeout=20).stdout[:3000]
    except Exception as e:  # pragma: no cover - depends on the machine
        text = f"snapshot failed: {e}"
    write(path, f"{VERSION} PC snapshot {clock():%Y-%m-%d %H:%M:%S}\n{text}")
    return path


def move_pin(std_root, nv, a):
    """T9 (G3, N8, A12): a pin move copies the script set AND writes the pin line, in one commit."""
    src = os.path.join(std_root, "protocol", "git-turn", "scripts", nv)
    dst = f"protocol/git-turn/scripts/{nv}"
    if os.path.exists(dst):
        return f"Pin: {dst} already present - nothing copied"
    shutil.copytree(src, dst, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    pinf = "protocol/PROTOCOL_PIN.md"
    with open(pinf, "a", encoding="utf-8", newline="\n") as f:
        f.write(f"- {clock():%Y-%m-%d %H:%M} pin moved to GTP {nv} - script set copied from the standards repo by "
                f"{VERSION} start --move-pin\n")
    git("add", "--", dst, pinf)
    commit(f"gtp({a.ai}): pin moved to GTP {nv} (script set copied + PROTOCOL_PIN line)", a.trailer, [dst, pinf])
    if not push_verified():
        pull_merge()
        if not push_verified():
            raise Stop(3, "pin move: push failed twice")
    return f"Pin: moved to {nv} ({dst} copied, {pinf} line added, pushed)"


def bom_commits(turn, since):
    """T11 (S4): commits since the claim whose message starts with a UTF-8 BOM and name this turn."""
    bad = []
    hashes = git("log", f"--since={since.isoformat()}", "--format=%H", check=False).stdout.split()
    for h in hashes:
        raw = subprocess.run([shutil.which("git") or "git", "cat-file", "commit", h], capture_output=True).stdout
        msg = raw.split(b"\n\n", 1)[1] if b"\n\n" in raw else b""
        if msg.startswith(b"\xef\xbb\xbf") and turn.encode() in msg:
            bad.append(h[:7])
    return bad


def pending_tool():
    hits = sorted(glob.glob(os.path.join(os.path.dirname(os.path.abspath(__file__)), "gtp_pending-add_*.py")))
    return hits[-1] if hits else None


def bound_scanner(cfg):
    """v1.18 E-18c (R6): one scanner - the gtp_secret-scan beside this script; the repo's own file only if the set has none."""
    hits = sorted(glob.glob(os.path.join(os.path.dirname(os.path.abspath(__file__)), "gtp_secret-scan_*.py")))
    return hits[-1] if hits else (cfg["secret_scan"] if os.path.isfile(cfg["secret_scan"]) else None)


def _list_file(tag, names, sep):
    path = os.path.join(out("rev-parse", "--git-dir"), f"gtp_{tag}_{os.getpid()}.txt")
    with open(path, "w", encoding="utf-8", newline="") as f:
        f.write(sep.join(names) + (sep if sep == "\n" else ""))
    return path


def scan_hold(cfg, files, must=()):
    """v1.18 E-18d (R7, R8): scan what is staged of `files`. A file with a blocking hit is unstaged and named (HELD); the
    clean files go on. Returns (clean staged files, held files). Stops (2) when a `must` file is held, when nothing is
    left to commit, or when the scanner itself fails (fail closed)."""
    staged = [f for f in git("diff", "--cached", "--name-only", "-z", "--", *files).stdout.split("\0") if f]
    sc = bound_scanner(cfg)
    if not sc:
        say(f"NOTE no secret scan: no gtp_secret-scan beside this script and no {cfg['secret_scan']} in this repo")
        return staged, []
    if os.path.abspath(sc) == os.path.abspath(cfg["secret_scan"]):  # a repo's own older scanner: all-or-nothing, as before
        r = subprocess.run([sys.executable, "-I", sc, *files], capture_output=True, text=True)
        say((r.stdout.strip().splitlines() or ["secret_scan: no output"])[-1])
        if r.returncode or "0 blocking" not in r.stdout:
            git("restore", "--staged", "--", *files)
            raise Stop(2, f"secret scan stopped the commit - files left unstaged:\n{r.stdout}{r.stderr}")
        return staged, []
    lst = _list_file("scan", [p for p in staged if os.path.isfile(p)], "\n")
    try:
        r = subprocess.run([sys.executable, "-I", sc, "--json", "--files-from", lst], capture_output=True, text=True,
                           encoding="utf-8", errors="replace")
    finally:
        os.remove(lst)
    held, summary, lines = set(), "", []
    for l in r.stdout.splitlines():
        try:
            h = json.loads(l)
        except ValueError:
            continue
        if "summary" in h:
            summary = h["summary"]
        elif h.get("class") in ("block", "review"):
            held.add(h["file"])
            lines.append(f"BLOCK {h['file']}:{h['line']}: {h['rule']} [{h['class']}: {h['kind']}]")
    say(summary or "secret_scan: no summary line")
    if r.returncode not in (0, 1) or not summary or (r.returncode == 1 and not held):
        git("restore", "--staged", "--", *files, check=False)
        raise Stop(2, f"secret scan failed (exit {r.returncode}) - nothing committed, files left unstaged:\n"
                      f"{r.stdout[-2000:]}{r.stderr[-2000:]}")
    if held:
        lst = _list_file("held", sorted(held), "\0")
        try:
            git("restore", "--staged", f"--pathspec-from-file={lst}", "--pathspec-file-nul", check=False)
        finally:
            os.remove(lst)
        for l in lines[:60]:
            say(l)
        for h in sorted(held):
            say(f"HELD {h} - not committed: blocking secret-scan hit. Check it (gtp_secret-judge, or read the line), "
                f"then run the step again")
    keep = [f for f in staged if f not in held]
    bad = [m for m in must if m.replace("\\", "/") in held]
    if bad or not keep:
        git("restore", "--staged", "--", *files, check=False)
        raise Stop(2, "secret scan stopped the commit - " + (f"{bad} must be clean" if bad else "every file of this step is held")
                   + "; files left unstaged")
    return keep, sorted(held)


def commit_list(msg, trailers, paths):
    """v1.18 E-18d: commit exactly these files; the names go through a list file (thousands of names on Windows)."""
    body = msg + ("\n\n" + "\n".join(trailers) if trailers else "")
    lst = _list_file("commit", list(paths), "\0")
    try:
        git("commit", "-q", "-m", body, f"--pathspec-from-file={lst}", "--pathspec-file-nul")
    finally:
        os.remove(lst)
    return out("rev-parse", "HEAD")


def pointer_record(path, a, home_repo, turn, home_sha, home_rec, since, now):
    """T10 (S3, M13): a short turn record in another clone this turn touched, pointing at the home turn."""
    here = os.getcwd()
    if not os.path.isdir(os.path.join(path, ".git")):
        return f"{path}: SKIPPED (not a git clone)"
    os.chdir(path)
    try:
        cfg = load_cfg()
        pull_merge()
        mine = [l for l in git("log", f"--since={since.isoformat()}", "--format=%h %ad %s", "--date=format:%H:%M",
                               "origin/main", check=False).stdout.splitlines() if l.strip()]
        slug = re.sub(r"[^a-z0-9]+", "-", f"pointer {os.path.basename(home_repo)} {turn}".lower()).strip("-")[:60]
        for attempt in range(1, 6):
            found = numbers_on_remote(cfg)
            tid = f"{cfg['prefix']}{(max(found) if found else 0) + 1:0{cfg['width']}d}"
            claim = f"{cfg['claims_root']}/{now:%Y/%m/%d}/{tid}-{a.session or 'pointer'}.claim"
            rec = f"{cfg['records_root']}/{now:%Y/%m/%d}/{tid}-{now:%H%M}-{slug}_pointer.md"
            write(claim, f"turn: {tid}\nai: {a.ai}\nturn_class: pointer\nhome: {home_repo} {turn} {home_sha}\n"
                         f"claimed: {now:%Y-%m-%d %H:%M} Europe/London\nmethod: {VERSION} close --also-touched\n")
            commits = "\n".join(f"- {l}" for l in mine) or "- none since the home claim (files may be uncommitted - check)"
            write(rec, f"# {tid} - {now:%Y-%m-%d %H:%M} Europe/London - pointer to {home_repo} {turn}\n\n## Metadata\n"
                       f"- AI: {a.ai}\n- Repo: {repo_name()} - branch main\n- Turn class: pointer (written by "
                       f"{VERSION} close --also-touched)\n- Home turn: {home_repo} {turn} (commit {home_sha}), record "
                       f"`{home_rec}`\n- Read at: {out('rev-parse', '--short', 'origin/main')}\n"
                       f"- User input fidelity: POINTER (stored in the home turn)\n"
                       f"- Assistant response fidelity: POINTER (in the home turn's record)\n\n## USER INPUT\n\n"
                       f"See the home turn {home_repo} {turn}.\n\n## ACTIONS / RESULTS\nCommits in this repo since the "
                       f"home turn's claim ({since:%Y-%m-%d %H:%M} UTC):\n{commits}\n\n## USAGE (UNAVAILABLE - "
                       f"pointer record; usage is in the home turn)\n\n## ASSISTANT RESPONSE\n\nSee the home turn.\n")
            git("add", "--", claim, rec)
            sha = commit(f"turn({a.ai}): {tid} pointer to {home_repo} {turn}", [f"GTP-Turn: {tid}", f"GTP-Home-Turn: {home_repo} {turn}"] + a.trailer, [claim, rec])
            if push_verified():
                return f"{repo_name()} {tid} {sha[:7]} `{rec}`"
            git("reset", "-q", "--soft", "HEAD~1")
            git("restore", "-q", "--staged", "--", claim, rec)
            for p in (claim, rec):
                os.replace(p, p + f".rejected-try{attempt}")
            pull_merge()
        return f"{path}: FAILED (push rejected 5 times)"
    except Stop as e:
        return f"{path}: FAILED ({e})"
    finally:
        os.chdir(here)


def cmd_stamp(a):
    """T5 (A7, G4): the stamp for a file name, from the PC clock; refuses a stamp already used in --folder."""
    now = clock()
    st = f"{now:%Y%m%d_%H%M}"
    if a.folder and os.path.isdir(a.folder) and any(st in n for n in os.listdir(a.folder)):
        say(f"STAMP-USED {st} in {a.folder} - wait for the next minute or add a suffix")
        return 8
    say(f"STAMP={st}")
    return 0


def cmd_step(a):
    """T6 (A5, S6): one call = pull, add only these files, commit `step(<ai>): T### ..`, push, PC time."""
    now = clock()
    cfg = load_cfg()
    rec = find_record(cfg, a.turn, a.record)
    pull_merge()
    files = [p.replace("\\", "/") for p in a.files]
    missing = [p for p in files if not os.path.exists(p)]
    if missing:
        raise Stop(5, f"not found: {missing}")
    if a.ran:
        log = f"evidence/run-logs/{now:%Y/%m/%d}/{a.turn}/commands.txt"
        os.makedirs(os.path.dirname(log), exist_ok=True)
        with open(log, "a", encoding="utf-8", newline="\n") as f:
            f.write(f"{now:%Y-%m-%d %H:%M:%S} {a.ran}\n")
        files.append(log)
    git("add", "--", *files)
    if not git("diff", "--cached", "--name-only", "--", *files).stdout.strip():
        say(f"Step {a.turn}: nothing to commit in {files}")
        return 0
    keep, held = scan_hold(cfg, files)  # v1.18 E-18d
    sha = commit_list(f"step({a.ai}): {a.turn} {a.msg}", [f"GTP-Turn: {a.turn}"] + a.trailer, keep)
    for attempt in range(1, 4):
        if push_verified():
            break
        pull_merge()
    else:
        raise Stop(3, "push failed 3 times - commit kept locally, not forced")
    md = read(rec)
    act = section(md, "ACTIONS / RESULTS")
    line = (f"- {now:%H:%M:%S} step commit {sha[:8]}: {a.msg} ({len(keep)} file(s)"
            + (f"; HELD by the secret scan, not committed: {', '.join(held[:20])}" if held else "") + ")\n")
    if act:
        md = md[:act[1]].rstrip("\n") + "\n" + line + "\n" + md[act[1]:]
        write(rec, md)
    say(f"Step {a.turn}: commit {sha[:7]}, pushed, verified. PC clock {clock():%Y-%m-%d %H:%M:%S}")
    return 0


def fill_pc_tokens(reply, now):
    """v1.15 E-15b: <PC-DATE>, <PC-HHMM>, <PC-TIME> (whole header). A line that already holds a date gets the time only."""
    date, hhmm = f"{now:%a %d %b %Y}", f"{now:%H:%M}"
    datere = re.compile(r"<PC-DATE>|\b(\d{4}-\d\d-\d\d|\d{1,2}[./]\d{1,2}[./]\d{2,4}|\d{1,2} (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\w* \d{4})")
    lines = []
    for ln in reply.split("\n"):
        if "<PC-TIME>" in ln:
            ln = ln.replace("<PC-TIME>", f"{hhmm} London" if datere.search(ln.replace("<PC-TIME>", "")) else f"{date}, {hhmm} London")
        lines.append(ln)
    return "\n".join(lines).replace("<PC-DATE>", date).replace("<PC-HHMM>", hhmm)


EVHEAD = re.compile(r"^[ \t>]*(?:#{1,6}[ \t]*)?(?:\*\*|__)?Git Evidence(?:\*\*|__)?[ \t]*:?[ \t]*$", re.I)


def strip_evidence(reply):
    """v1.15 E-15c: every hand-written Git Evidence block (heading line + its `- ` lines, a code fence around it
    included) is removed; the first becomes <GIT-EVIDENCE> unless the reply already has the placeholder."""
    src, out, i, put = reply.split("\n"), [], 0, "<GIT-EVIDENCE>" in reply
    while i < len(src):
        if EVHEAD.match(src[i]):
            fenced_before = bool(out) and out[-1].strip().startswith("```")
            j = i + 1
            while j < len(src) and re.match(r"^[ \t>]*[-*] ", src[j]):
                j += 1
            if fenced_before and j < len(src) and src[j].strip().startswith("```"):
                out.pop()
                j += 1
            if not put:
                out.append("<GIT-EVIDENCE>")
                put = True
            i = j
            continue
        out.append(src[i])
        i += 1
    return "\n".join(out)


def evidence_blocks(reply):
    """v1.15 E-15c: line counts of the Git Evidence blocks in the reply (heading + `- ` lines)."""
    src, res = reply.split("\n"), []
    for i, ln in enumerate(src):
        if EVHEAD.match(ln):
            j = i + 1
            while j < len(src) and re.match(r"^[ \t>]*[-*] ", src[j]):
                j += 1
            res.append(j - i)
    return res


def ensure_hooks():
    """v1.16 E-16b: make the hooks follow this repo's pinned set. Missing / off / older canonical set -> the pinned set's
    hook-install --ensure (warn mode and mode file kept; it commits only hook files, the claim push carries them).
    Another tool's core.hooksPath and a scoped package (scripts/<not vX.Y>) are never replaced: only
    core.hooksPath=.githooks is switched on locally so they run. Never raises."""
    try:
        top = out("rev-parse", "--show-toplevel")
        sets = _newest_set(os.path.join(top, "protocol", "git-turn", "scripts"))
        if not sets:
            return "Hooks: no GTP set in this repo - not changed"
        pv = f"v{sets[0]}.{sets[1]}"
        hp = git("config", "core.hooksPath", check=False).stdout.strip()
        pp = os.path.join(top, ".githooks", "pre-push")
        m = re.search(r"protocol/git-turn/scripts/([^/\"\s]+)/gtp_pre-push", read(pp) if os.path.isfile(pp) else "")
        target = m.group(1) if m else None
        if hp and hp.replace("\\", "/").rstrip("/") != ".githooks":
            return f"Hooks: core.hooksPath={hp} belongs to another tool - not changed"
        if target and not re.fullmatch(r"v\d+\.\d+", target):
            called = re.search(r"scripts/[^/\"\s]+/(gtp_pre-push[^\"\s]*\.py)", read(pp))  # v1.17 E-17a
            if not called or not os.path.isfile(os.path.join(top, "protocol", "git-turn", "scripts", target, called.group(1))):
                return (f"Hooks: scoped package {target}: the script its pre-push calls is not in this clone - not "
                        f"switched on (it would stop every push); core.hooksPath={hp or '(unset)'}")
            if not hp:
                git("config", "core.hooksPath", ".githooks", check=False)
            return f"Hooks: scoped package {target} kept (its owner moves it) - core.hooksPath=.githooks, {hook_state()}"
        if target == pv and hp and hook_state() == "LIVE":
            return f"Hooks: LIVE on the pinned set {pv}"
        hi = sorted(glob.glob(os.path.join(top, "protocol", "git-turn", "scripts", pv, "gtp_hook-install_*.py")))
        if not hi:
            return f"Hooks: no hook-install in {pv} - not changed"
        r = subprocess.run([sys.executable, "-I", hi[-1], "--ensure"], cwd=top, capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=120)
        last = ((r.stdout or "").strip().splitlines() or [(r.stderr or "").strip()[-200:] or f"exit {r.returncode}"])[-1]
        return f"Hooks: {target or 'none'} -> {pv}: {last} - now {hook_state()}"
    except Exception as e:  # pragma: no cover - never stop a start for this
        return f"Hooks: check failed ({e}) - not changed"


def expand_includes(paths):
    """v1.14 E-14b: a folder in --include means its new and changed files (it staged nothing in v1.13)."""
    res = []
    for p in paths:
        p = p.replace("\\", "/").rstrip("/")
        if os.path.isdir(p):
            got = git("ls-files", "-o", "-m", "--exclude-standard", "--", p, check=False).stdout.split("\n")
            res += [g.strip() for g in got if g.strip()]
        else:
            res.append(p)
    return res


def main(argv=None):
    ap = argparse.ArgumentParser(prog="gtp_chat_turn", description=VERSION)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("start")
    s.add_argument("--ai", required=True)
    s.add_argument("--session", required=True)
    s.add_argument("--topic", required=True)
    s.add_argument("--input-file", required=True)
    s.add_argument("--turn-class", default="live", choices=["live", "scheduled", "interruption", "retrospective"])
    s.add_argument("--arrived", default=None, type=lambda v: v if re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", v) else ap.error("--arrived is HH:MM"))
    s.add_argument("--surface", default="chat page")
    s.add_argument("--model", default="unknown")
    s.add_argument("--page", default="")
    s.add_argument("--standards", default=None, help="path of the ai-workspace-standards clone (default: ../ai-workspace-standards)")
    s.add_argument("--move-pin", action="store_true", help="v1.13: copy the newest standards set and write the pin line (v1.16: default)")
    s.add_argument("--no-move-pin", action="store_true", help="v1.16: keep a lagging pin where it is")
    s.add_argument("--trailer", action="append", default=[])
    c = sub.add_parser("close")
    c.add_argument("--turn", required=True)
    c.add_argument("--ai", required=True)
    c.add_argument("--reply-file", default=None)
    c.add_argument("--topic", default=None)
    c.add_argument("--summary", default=None)
    c.add_argument("--research", default="none")
    c.add_argument("--gaps", default="none")
    c.add_argument("--record", default=None)
    c.add_argument("--include", action="append", default=[])
    c.add_argument("--trailer", action="append", default=[])
    c.add_argument("--also-touched", action="append", default=[], help="v1.13: path of another clone this turn changed")
    c.add_argument("--side-finding", action="append", default=[], help="v1.13: one line -> pending register P-id")
    c.add_argument("--standards", default=None)
    c.add_argument("--session", default="", help="v1.13: session id for pointer claims")
    st = sub.add_parser("step")
    st.add_argument("--turn", required=True)
    st.add_argument("--ai", required=True)
    st.add_argument("--msg", required=True)
    st.add_argument("--record", default=None)
    st.add_argument("--ran", default=None, help="command summary for evidence/run-logs/<day>/T###/commands.txt")
    st.add_argument("--trailer", action="append", default=[])
    st.add_argument("files", nargs="+")
    sp = sub.add_parser("stamp")
    sp.add_argument("--folder", default=None)
    a = ap.parse_args(argv)
    try:
        return {"start": cmd_start, "close": cmd_close, "step": cmd_step, "stamp": cmd_stamp}[a.cmd](a)
    except Stop as e:
        print(f"[gtp_chat_turn] STOP ({e.code}): {e}", file=sys.stderr)
        return e.code


if __name__ == "__main__":  # pragma: no cover
    for _s in (sys.stdout, sys.stderr):
        try:
            _s.reconfigure(encoding="utf-8")
        except (AttributeError, ValueError):
            pass
    sys.exit(main())
