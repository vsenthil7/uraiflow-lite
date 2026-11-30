#!/usr/bin/env python3
"""gtp_secret-scan v1.18 - pre-commit secret scan that judges the VALUE, not the variable name.
[GTP v1.18, 2026-11-22 11:22, claude (Fable 5.2), home turn git-protocol-improvement-lab T755: rewritten - R1..R8 of the uis handout
 handover/inbox/2026/11/22/ui-standards-workbench__uis_claude_gtp-improvement-handout_secret-scan_v001_20261122_0935.md]
[GTP v1.11-v1.17 scanner kept unchanged in scripts/v1.17/ and in backups/2026/11/22/gpil-T755_before-gtp-v1.18/]

WHAT THIS SCRIPT IS FOR (one job): a live credential must never enter Git history. A push is permanent, every AI and
every clone gets it, and a workbench may be shared or go public later. It is NOT a virus check, not a file-corruption
check and not a size check - other steps do those.

WHY THE OLD ONE FAILED (scripts/secret_scan.py of 2026-10-17 and gtp_secret-scan v1.10-v1.17), measured in
ui-standards-workbench T005: 88 public vendor files blocked, 160 hits, 0 real secrets.
 1. "assigned secret" matched NAMES: a key word (password, secret, api_key ..), then `:` or `=`, then an OPTIONAL quote,
    then any 12+ letters, dots or underscores. So `api_key=args.key` style code was a "secret" (147 of 160 hits).
    (This paragraph is worded so that the old scanner, which still guards the lab, does not block its own successor.)
 2. The value was never tested (no literal, no digits, no randomness): "SendGridApiKey" = a real 40-character key.
 3. The allow-list was six strings, case-sensitive, looked only inside the match (user:password@localhost blocked).
 4. No idea where a file came from: a byte copy of a public repo was treated like our own config. No "checked once".
 5. Two scanners; chat pages ran the oldest one.  6. One hit stopped a whole step (fixed in gtp_chat-turn v1.18).
 7. Hit lines had no fixed shape, so scripts could not read them.

HOW v1.18 DECIDES (every hit gets a class):
  block    - a known key shape (sk-.., AKIA.., ghp_.., PEM WITH a body, JWT ...) whose value looks real. Blocks everywhere,
             also in vendored folders. Only `--accept --accept-strong` can record it as checked.
  review   - a quoted literal (or bare config value) behind password/secret/api_key/.. that looks like a real value, a
             database URL with a password, a Bearer token. Blocks, but can be judged: gtp_secret-judge asks an AI with the
             value masked, or the page AI reads it and runs `--accept`. In a vendored folder it is only a warning.
  warn     - visible dummy (password, example, changeme, localhost, ABCDEFGH.., xxxx), PEM header with no body, phone-like,
             in-command password shapes (E-SW1/5, unchanged). Never blocks.
  accepted - same file sha256 + line + rule is in the baseline (.gtp_secret-baseline.jsonl): checked before, not asked again.
             A changed file has a new sha256 and is checked again.
  reference- `api_key=args.key`, env lookups, ${..}/{{..}} templates, function calls: not a secret, not even a warning
             (shown only with --json).
Exit 0 = nothing blocking, 1 = at least one block/review hit, 3 = usage or config error. The value is never printed.

Usage (repo root):
  python -I gtp_secret-scan_*.py                      scan the files staged in this repo
  python -I gtp_secret-scan_*.py <path>...            scan files/folders
  ... --files-from <file>                             one path per line (long lists)
  ... --json                                          one JSON object per hit + one summary object (R8)
  ... --report <file.jsonl>                           also write every hit there (commit it beside vendored files, R4)
  ... --packet                                        with --json: add the line with the value masked (for the judge)
  ... --accept --by "<who, turn>" --reason "<why>" [--accept-strong] <path>...
                                                      record the current review hits of these files as checked (R5)
Config `.gtp_secret-scan.json` in the repo root (optional):
  {"vendored": [{"path": "claude/external-snapshots/", "reason": "byte copies of public repos", "source": "https://.."}],
   "baseline": ".gtp_secret-baseline.jsonl"}
"""
import os
import os as _gtp_os  # E-SW4 (GTP v1.10): never start git/gh from the repo folder
_gtp_os.environ["NoDefaultCurrentDirectoryInExePath"] = "1"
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
    _GTP_FOUND[name] = name
    return name
import datetime
import hashlib
import json
import math
import re
import subprocess
import sys

VERSION = "gtp_secret-scan v1.18"
CONFIG = ".gtp_secret-scan.json"
BASELINE = ".gtp_secret-baseline.jsonl"

# ---- known key shapes (R3): (rule, regex, group holding the random body) -------------------------------------------
SHAPES = [
    ("openai/anthropic key", r"\bsk-(?:ant-)?([A-Za-z0-9_-]{20,})", 1),
    ("stripe webhook secret", r"\bwhsec_([A-Za-z0-9]{8,})", 1),
    ("stripe live key", r"\b[sr]k_live_([A-Za-z0-9]{16,})", 1),
    ("aws access key", r"\bAKIA([0-9A-Z]{16})\b", 1),
    ("google api key", r"\bAIza([0-9A-Za-z_-]{35})\b", 1),
    ("github token", r"\bgh[pousr]_([A-Za-z0-9]{36,})\b", 1),
    ("gitlab token", r"\bglpat-([A-Za-z0-9_\-]{20,})", 1),
    ("npm token", r"\bnpm_([A-Za-z0-9]{36})\b", 1),
    ("slack token", r"\bxox[baprs]-([A-Za-z0-9-]{20,})", 1),
    ("jwt", r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ([A-Za-z0-9_-]{10,})\.[A-Za-z0-9_-]{5,}", 1),
]
PEM = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
B64LINE = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")
BEARER = re.compile(r"Bearer\s+([A-Za-z0-9._\-+/=]{20,})")
CRED_URL = re.compile(r"\b(postgres|postgresql|redis|mysql|mongodb|amqp|mssql)(\+\w+)?://([^\s:/@]*):([^\s@]+)@([^\s/:?\"'`)]+)")
ASSIGN = re.compile(r"(?i)\b(password|passwd|secret|api_key|apikey|access_token)([\"'`]?)\s*[:=]\s*(?=(.{0,400}))")
WARN = {"phone-like": r"\+\d[\d \-]{9,}\d"}
IN_CMD = {  # E-SW1 (v1.10) + E-SW5 (v1.11): passwords inside commands - WARN only, unchanged
    "mysql -p<pwd>": r"\bmysql(dump)?\b[^\n]*\s-p(?!\s)[^\s'\"]{4,}",
    "--password <pwd>": r"--pass(word)?[ =](?!\$|%|\{|<)['\"]?[^\s'\"$%<]{6,}",
    "curl -u user:pwd": r"\bcurl\b[^\n]*\s(-u|--user)\s+['\"]?[^\s:'\"]+:(?!\$|%)[^\s'\"]{4,}",
    "sshpass -p <pwd>": r"\bsshpass\s+-p\s*['\"]?(?!\$|%)[^\s'\"]{4,}",
    "net use /user <pwd>": r"(?i)\bnet\s+use\b[^\n]*/user:\S+\s+(?!\*)['\"]?[^\s/'\"]{4,}",
    "SecureString plain": r"(?i)ConvertTo-SecureString\s+['\"][^'\"]{4,}['\"]\s+-AsPlainText",
    "PGPASSWORD=<pwd>": r"\b(PGPASSWORD|MYSQL_PWD|SSHPASS)=(?!\$|%)['\"]?[^\s'\"]{4,}",
    "git url with pwd": r"https?://[^\s/:@]+:(?!\$|%)[^\s/@]{6,}@(github|gitlab|bitbucket|dev\.azure)",
    "redis-cli -a <pwd>": r"\bredis-cli\b[^\n]*\s-a\s+(?!\$|%|\{|<)['\"]?[^\s'\"]{4,}",
    "mongo -p <pwd>": r"\bmongo(sh|dump|restore|export|import)?\b[^\n]*\s(-p|--password)\s+(?!\$|%|\{|<)['\"]?[^\s'\"]{4,}",
    "sqlcmd -P <pwd>": r"\b(sqlcmd|bcp)\b[^\n]*\s-P\s+(?!\$|%|\{|<)['\"]?[^\s'\"]{4,}",
    "plink/pscp -pw <pwd>": r"\b(plink|pscp|psftp)\b[^\n]*\s-pw\s+(?!\$|%|\{|<)['\"]?[^\s'\"]{4,}",
    "login -p <pwd>": r"\b(az|docker|podman|helm|oc|vault|heroku)\b[^\n]*\blogin\b[^\n]*\s-p\s+(?!\$|%|\{|<)['\"]?[^\s'\"]{4,}",
    "--token <value>": r"--(token|api-key|apikey|auth-token|access-token)[ =](?!\$|%|\{|<)['\"]?[A-Za-z0-9_\-./+]{16,}",
    "key in http header": r"(?i)\b(x-api-key|apikey|api-key|private-token|x-auth-token)\s*:\s*(?!\$|%)[A-Za-z0-9_\-./+]{16,}",
    "NAME_TOKEN=<value>": r"\b[A-Z][A-Z0-9_]*(TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|ACCESS_KEY|PRIVATE_KEY)=(?!\$|%)['\"]?[A-Za-z0-9_\-./+]{16,}",
    "azure AccountKey=": r"AccountKey=[A-Za-z0-9+/]{40,}={0,2}",
    "supabase token": r"\bsbp_[A-Za-z0-9]{40}\b",
}
IN_CMD_ALLOW = ("[REDACTED", "EXAMPLE", "xxxx", "your-", "YOUR_", "<password>", "****", "<pwd>", "<value>")

DUMMY = ("example", "sample", "dummy", "fake", "test", "changeme", "change-me", "change_me", "placeholder", "password",
         "passwd", "passw0rd", "secret", "your", "xxxx", "redacted", "lorem", "demo", "mock", "fixture", "todo", "insert",
         "replace", "abc123", "123456", "qwerty", "secure", "admin", "default", "localhost", "mykey", "my-key", "my_key",
         "token", "apikey", "api_key", "api-key", "here", "value", "string", "null", "none", "****", "....")
DUMMY_PASS = {"password", "pass", "passwd", "pwd", "secret", "postgres", "root", "admin", "user", "guest", "test", "example",
              "changeme", "mysecretpassword", "mypassword", "yourpassword", "redis", "mysql", "mongo", "dbpass", "foobar"}
DUMMY_HOST = re.compile(r"(?i)^(localhost|127\.0\.0\.1|0\.0\.0\.0|host|hostname|server|db|database|.*\.(local|test|example)|"
                        r"(.*\.)?example\.(com|org|net)|host\.docker\.internal)$")
TEMPLATE = re.compile(r"\$\{|\{\{|\$\(|\$[A-Za-z_]|%[A-Za-z_(]|<[^>\s]+>|\{[A-Za-z_][\w.]*\}|#\{|\*{3,}|\.{3,}")


def entropy(s):
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in (s.count(ch) for ch in set(s)))


def sequential(s):
    """ABCDEFGH, 12345678, aaaaaaa: at least half of the neighbouring characters are the same or one apart."""
    if len(s) < 6:
        return False
    near = sum(1 for a, b in zip(s, s[1:]) if abs(ord(a) - ord(b)) <= 1)
    return near / (len(s) - 1) >= 0.5 or len(set(s)) <= 4


def wordlike(s):
    """Made of words (SendGridApiKey, access-history, tokens.access_token): letter chunks average 3+ characters."""
    chunks = re.findall(r"[A-Z]?[a-z]+|[A-Z]+", s)
    if not chunks:
        return False
    letters = sum(len(c) for c in chunks)
    if len(chunks) == 1 and letters >= 20 and entropy(s) >= 3.8:
        return False  # one long lower-case random run
    return letters / len(chunks) >= 3.0


def has_dummy(s):
    low = s.lower()
    return any(d in low for d in DUMMY)


def looks_real_body(body):
    """Body of a known key shape: random enough, no dummy word, not a run like ABCDEFGH."""
    if re.fullmatch(r"[a-z_\-]+", body):
        return False  # sk-some-css-class-name: lower-case words only
    return len(set(body)) >= 8 and not sequential(body) and not has_dummy(body) and not TEMPLATE.search(body)


def identifier_like(tok):
    """sha256_hmac_v2, tokens.access_token2: a code name, each part letters then at most 3 digits."""
    parts = re.split(r"[_.]", tok)
    return len(parts) >= 2 and all(re.fullmatch(r"[A-Za-z]+\d{0,3}", p) for p in parts)


def pem_body(text):
    """A real key body: a 40+ character base64 run with upper, lower and digit."""
    for seg in re.split(r"[\s\"'`,;]+", text.replace("\\n", "\n")):
        if re.fullmatch(r"[A-Za-z0-9+/]{40,}={0,2}", seg) and re.search(r"\d", seg) and re.search(r"[a-z]", seg) \
                and re.search(r"[A-Z]", seg):
            return True
    return False


def looks_secret_literal(v):
    """A literal behind password/secret/api_key: does the VALUE look like something a person must keep private?"""
    if len(v) < 12 or has_dummy(v) or sequential(v) or TEMPLATE.search(v):
        return False
    if "://" in v or re.search(r"[\\/].*\.\w{2,5}$", v) or v.startswith(("/", "./", "~", "C:\\")):
        return False  # url or file path
    if re.search(r"\d", v) and re.search(r"[A-Za-z]", v):
        return True
    return not wordlike(v) and entropy(v) >= 3.5 and not v.isdigit()


REGEXY = re.compile(r"\[[^\]]*[A-Za-z0-9]-[A-Za-z0-9][^\]]*\]|\{\d+,\d*\}|\\[bsdwSDW]|\(\?[:=!i]")
ENV_LOOKUP = re.compile(r"(?i)(process\.env|os\.environ|os\.getenv|env|secrets|vars|config|settings|environment|"
                        r"credentials|args|options|opts|params|self|this)[.\[(]")
CONF_EXT = (".env", ".ini", ".cfg", ".conf", ".properties", ".toml", ".tfvars", ".yaml", ".yml")


def config_like(path):
    b = os.path.basename(path).lower()
    return b.startswith(".env") or b.endswith(CONF_EXT)


def classify_assign(m, conf=False):
    """-> (class, kind, value) for a `password = ...` style match. R1 + R2.
    conf: a key=value config file (.env, .ini, .yaml ..) - there a bare word-like value can be a passphrase."""
    rhs = m.group(3).strip()
    q = re.match(r"([frbuFRBU]{0,2})([\"'`])", rhs)
    if q:
        quote, body = q.group(2), rhs[q.end():]
        end = body.find(quote)
        val = body if end < 0 else body[:end]
        if "f" in q.group(1).lower() and "{" in val:
            return "reference", "template", val
        if TEMPLATE.search(val):
            return "reference", "template", val
        if REGEXY.search(val):  # corpus C, 2026-11-22: a scanner's own rule table ("..secret": r"whsec_[A-Za-z0-9]{8,}")
            return "warn", "literal is a regex pattern", val
        if looks_secret_literal(val):
            return "review", "literal looks real", val
        if len(val) >= 12:
            return "warn", "dummy or word-like literal", val
        return "reference", "short literal", val
    tok = re.split(r"[\s,;#]", rhs, 1)[0] if rhs else ""
    if len(tok) < 12:
        return "reference", "short or empty", tok
    if re.search(r"[(){}\[\]<>$%|&*]", rhs[:len(tok) + 2]) or TEMPLATE.search(tok) or ENV_LOOKUP.match(tok) \
            or identifier_like(tok.rstrip("!?")):
        return "reference", "code reference", tok
    if conf and not has_dummy(tok) and not sequential(tok) and "://" not in tok and not identifier_like(tok) \
            and not re.search(r"[\\/].*\.\w{2,5}$", tok):
        return "review", "bare value in a config file", tok
    if wordlike(tok) or identifier_like(tok):
        return "reference", "code reference", tok
    if looks_secret_literal(tok):
        return "review", "bare value looks real", tok
    return "reference", "bare word", tok


def classify_url(m):
    user, pwd, host = m.group(3), m.group(4), m.group(5)
    if TEMPLATE.search(pwd) or TEMPLATE.search(host) or TEMPLATE.search(user or ""):
        return "reference", "template", pwd
    if pwd.lower() in DUMMY_PASS or has_dummy(pwd) or DUMMY_HOST.match(host) or sequential(pwd):
        return "warn", "dummy password or local/example host", pwd
    return "review", "database url with a password", pwd


def load_config(path):
    cfg = {"vendored": [], "baseline": BASELINE}
    if os.path.isfile(path):
        try:
            with open(path, encoding="utf-8") as f:
                cfg.update(json.load(f))
        except (OSError, ValueError) as e:
            print(f"secret_scan: config {path} unreadable ({e}) - STOP", file=sys.stderr)
            sys.exit(3)
    cfg["vendored"] = [(v["path"].replace("\\", "/").strip("/") + "/") for v in cfg.get("vendored", []) if v.get("path")]
    return cfg


def load_baseline(path):
    acc = {}
    if os.path.isfile(path):
        with open(path, encoding="utf-8") as f:
            for l in f:
                try:
                    e = json.loads(l)
                    acc[(e["sha256"], int(e["line"]), e["rule"])] = e
                except (ValueError, KeyError, TypeError):
                    continue
    return acc


def rel(path):
    try:
        r = os.path.relpath(path)
    except ValueError:
        r = path
    return r.replace("\\", "/")


def is_vendored(path, cfg, forced):
    if forced == "vendored":
        return True
    if forced == "normal":
        return False
    r = rel(path)
    return any(r.startswith(v) for v in cfg["vendored"])


def scan_text(lines, conf=False):
    """Yield (line_no, rule, class, kind, value, span) - class before vendored/baseline are applied."""
    for n, line in enumerate(lines, 1):
        for rule, pat, grp in SHAPES:
            for m in re.finditer(pat, line):
                body = m.group(grp)
                if looks_real_body(body):
                    yield n, rule, "block", "key shape, value looks real", m.group(0), m.span()
                else:
                    yield n, rule, "warn", "key shape with a dummy value", m.group(0), m.span()
        m = PEM.search(line)
        if m:
            rest = line[m.end():] + "\n" + "\n".join(lines[n:n + 3])
            if pem_body(rest):
                yield n, "private key", "block", "PEM header with a key body", m.group(0), m.span()
            else:
                yield n, "private key", "warn", "PEM header without a body", m.group(0), m.span()
        for m in BEARER.finditer(line):
            v = m.group(1)
            if any(re.search(p, v) for _, p, _ in SHAPES):
                continue  # already reported by its shape
            if looks_secret_literal(v) and not wordlike(v):
                yield n, "bearer token", "review", "token looks real", v, m.span(1)
            else:
                yield n, "bearer token", "warn", "dummy or word-like token", v, m.span(1)
        for m in CRED_URL.finditer(line):
            c, k, v = classify_url(m)
            yield n, "credentialed url", c, k, v, m.span(4)
        for m in ASSIGN.finditer(line):
            c, k, v = classify_assign(m, conf)
            if c == "review" and m.group(2):
                # "key": "value" (JSON style). The old scanner never matched this form. Corpus C (2026-11-22) showed it
                # would add new blocks on captured web pages, so in v1.18 it is reported but does not block.
                c, k = "warn", "quoted key name (JSON style), new in v1.18 - warn only: " + k
            if not any(re.search(p, v) for _, p, _ in SHAPES):
                at = line.find(v, m.end()) if v else m.end()
                at = m.end() if at < 0 else at
                yield n, "assigned secret", c, k, v, (at, at + len(v))
        for name, pat in WARN.items():
            if re.search(pat, line):
                yield n, name, "warn", "check by eye", "", (0, 0)
        if not any(a in line for a in IN_CMD_ALLOW):
            for name, pat in IN_CMD.items():
                if re.search(pat, line):
                    yield n, "in-command password? " + name, "warn", "E-SW1, check by eye", "", (0, 0)


def mix(v):
    return "".join(t for t, p in (("A", r"[A-Z]"), ("a", r"[a-z]"), ("9", r"\d"), ("#", r"[^A-Za-z0-9]")) if re.search(p, v))


def staged():
    out = subprocess.run([_GTP_EXE("git"), "diff", "--cached", "--name-only", "-z", "--diff-filter=ACM"],
                         capture_output=True, check=True).stdout.decode("utf-8", "replace").split("\0")
    return [f for f in out if f and os.path.isfile(f)]


def expand(args):
    res = []
    for a in args:
        if os.path.isdir(a):
            for root, dirs, fs in os.walk(a):
                dirs[:] = [d for d in dirs if d != ".git"]
                res += [os.path.join(root, f) for f in fs]
        else:
            res.append(a)
    return res


def main(argv):
    opt = {"json": False, "packet": False, "accept": False, "strong": False, "report": None, "by": "", "reason": "",
           "config": CONFIG, "mode": None, "from": None}
    paths, it = [], iter(argv)
    for a in it:
        if a == "--json": opt["json"] = True
        elif a == "--packet": opt["packet"] = True
        elif a == "--accept": opt["accept"] = True
        elif a == "--accept-strong": opt["strong"] = True
        elif a in ("--report", "--by", "--reason", "--config", "--mode", "--files-from"):
            try:
                opt[{"--files-from": "from"}.get(a, a[2:])] = next(it)
            except StopIteration:
                print(f"secret_scan: {a} needs a value", file=sys.stderr)
                return 3
        elif a.startswith("--"):
            print(f"secret_scan: unknown option {a}", file=sys.stderr)
            return 3
        else:
            paths.append(a)
    if opt["from"]:
        with open(opt["from"], encoding="utf-8") as f:
            paths += [l.rstrip("\r\n") for l in f if l.strip()]
    if opt["accept"] and (not opt["by"] or not opt["reason"] or not paths):
        print("secret_scan: --accept needs --by, --reason and the paths", file=sys.stderr)
        return 3
    cfg = load_config(opt["config"])
    base = load_baseline(cfg["baseline"])
    files = expand(paths) if paths else staged()
    counts = {"block": 0, "review": 0, "warn": 0, "accepted": 0, "reference": 0}
    hits, new_base = [], []
    for f in files:
        try:
            raw = open(f, "rb").read()
        except OSError:
            continue
        if b"\0" in raw[:8192]:
            continue  # binary
        sha = hashlib.sha256(raw).hexdigest()
        lines = raw.decode("utf-8", "ignore").splitlines()
        vend = is_vendored(f, cfg, opt["mode"])
        for n, rule, cls, kind, val, span in scan_text(lines, config_like(f)):
            e = base.get((sha, n, rule))
            if cls in ("block", "review") and e and (cls == "review" or e.get("strong")):
                cls, kind = "accepted", f"baseline: {e.get('by', '?')} {e.get('when', '')}"
            elif cls == "review" and vend:
                cls, kind = "warn", "vendored path: " + kind
            if opt["accept"] and (cls == "review" or (cls == "block" and opt["strong"])):
                new_base.append({"sha256": sha, "file": rel(f), "line": n, "rule": rule, "verdict": "not-secret",
                                 "strong": cls == "block", "by": opt["by"], "reason": opt["reason"],
                                 "when": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
                                 "scanner": VERSION})
                cls, kind = "accepted", "baseline: just recorded"
            counts[cls] += 1
            h = {"file": rel(f), "line": n, "rule": rule, "class": cls, "kind": kind, "len": len(val), "mix": mix(val),
                 "sha256": sha, "vendored": vend}
            if opt["packet"] and val:
                l = lines[n - 1]
                h["masked"] = (l[max(0, span[0] - 160):span[0]] + f"<VALUE len={len(val)} mix={mix(val)} entropy={entropy(val):.1f}>"
                               + l[span[1]:span[1] + 160])
            hits.append(h)
    if new_base:
        with open(cfg["baseline"], "a", encoding="utf-8", newline="\n") as f:
            for e in new_base:
                f.write(json.dumps(e, ensure_ascii=False) + "\n")
    blocking = counts["block"] + counts["review"]
    summary = (f"secret_scan: {blocking} blocking, {counts['warn']} warnings "
               f"({counts['block']} key-shape, {counts['review']} to review, {counts['accepted']} accepted, "
               f"{counts['reference']} references ignored, {len(files)} files) [{VERSION}]")
    if opt["report"]:
        os.makedirs(os.path.dirname(os.path.abspath(opt["report"])), exist_ok=True)
        with open(opt["report"], "w", encoding="utf-8", newline="\n") as f:
            for h in hits:
                f.write(json.dumps(h, ensure_ascii=False) + "\n")
            f.write(json.dumps({"summary": summary, "counts": counts, "files": len(files)}) + "\n")
    if opt["json"]:
        for h in hits:
            print(json.dumps(h, ensure_ascii=False))
        print(json.dumps({"summary": summary, "counts": counts, "files": len(files), "blocking": blocking}))
    else:
        for h in hits:
            if h["class"] in ("block", "review"):
                print(f"BLOCK {h['file']}:{h['line']}: {h['rule']} [{h['class']}: {h['kind']}]")
            elif h["class"] in ("warn", "accepted"):
                print(f"warn  {h['file']}:{h['line']}: {h['rule']} [{h['class']}: {h['kind']}]")
        print(summary)
    return 1 if blocking else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
