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

Copied from vsenthil7/claude-history-workbench@026abdc scripts/usage_session.py on 2026-10-12; only this line was added.
Per-turn token usage for one Claude cloud session, from its transcript
(~/.claude/projects/<dir>/<session>.jsonl). MEASURED, not estimated:
these are the usage numbers the API returned for each model call.

A "turn" starts at each real Senthil message (not tool results / system notes).
Each model call is counted once (deduplicated by message id).

Effective units = input + 0.1*cache_read + 2*cache_write + 5*output
(relative cost weights in "regular input token" units; approximate).

Usage: python3 -I usage_session.py <session.jsonl> <out_csv>
Prints a markdown table; writes the CSV.
"""
import csv, json, sys

src, out = sys.argv[1], sys.argv[2]
turns, cur, seen = [], None, set()


def is_real_user(d):
    if d.get("type") != "user" or d.get("isMeta") or d.get("toolUseResult") is not None:
        return False
    c = d.get("message", {}).get("content")
    if isinstance(c, list):
        if any(x.get("type") == "tool_result" for x in c):
            return False
        txt = " ".join(x.get("text", "") for x in c if x.get("type") == "text")
    else:
        txt = c or ""
    # skip harness-injected messages (system reminders only, file-delivery notes, skill bodies)
    body = txt.split("</system-reminder>")[-1].strip()
    return bool(body) and not body.startswith(("The files from earlier", "Show me where this session's tokens", "Tool loaded"))


for line in open(src, encoding="utf-8"):
    d = json.loads(line)
    if is_real_user(d):
        cur = dict(turn_start_utc=d["timestamp"], calls=0, input=0, cache_read=0, cache_write=0, output=0)
        turns.append(cur)
    elif d.get("type") == "assistant" and cur is not None:
        m = d.get("message", {})
        mid, u = m.get("id"), m.get("usage") or {}
        if not mid or mid in seen or u.get("output_tokens") is None:
            continue
        seen.add(mid)
        cur["calls"] += 1
        cur["input"] += u.get("input_tokens") or 0
        cur["cache_read"] += u.get("cache_read_input_tokens") or 0
        cur["cache_write"] += u.get("cache_creation_input_tokens") or 0
        cur["output"] += u.get("output_tokens") or 0

for t in turns:
    t["effective_units"] = round(t["input"] + 0.1 * t["cache_read"] + 2 * t["cache_write"] + 5 * t["output"])

with open(out, "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(turns[0].keys())); w.writeheader(); w.writerows(turns)

print("| turn start (UTC) | model calls | input | cache read | cache write | output | effective units |")
print("|---|---|---|---|---|---|---|")
tot = {k: 0 for k in ("calls", "input", "cache_read", "cache_write", "output", "effective_units")}
for t in turns:
    print(f"| {t['turn_start_utc'][:16]} | {t['calls']} | {t['input']:,} | {t['cache_read']:,} | {t['cache_write']:,} | {t['output']:,} | {t['effective_units']:,} |")
    for k in tot: tot[k] += t[k]
print(f"| **total** | {tot['calls']} | {tot['input']:,} | {tot['cache_read']:,} | {tot['cache_write']:,} | {tot['output']:,} | {tot['effective_units']:,} |")
