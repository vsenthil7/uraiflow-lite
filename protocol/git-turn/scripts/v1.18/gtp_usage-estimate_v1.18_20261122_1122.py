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

ESTIMATE of tokens for a turn on a surface that exposes no usage numbers
(Claude.ai chat, ChatGPT, Perplexity, Gemini web).

It counts only the visible text of the user prompt and the reply
(characters / 4). Real usage is higher: the model re-reads the whole
conversation, system prompt and tool output on every step. Label the
result ESTIMATE (lower bound). Never present it as MEASURED.

Usage:
  python3 -I usage_estimate.py <turn_record.md>
    reads the USER INPUT and ASSISTANT RESPONSE sections of a turn record
  python3 -I usage_estimate.py --text <prompt.txt> <reply.txt>
Prints one markdown row: prompt chars, reply chars, est. prompt tokens, est. reply tokens.
"""
import re
import sys


def section(md, name):
    m = re.search(r"^## " + re.escape(name) + r"\s*\n(.*?)(?=^## |\Z)", md, re.S | re.M)
    if not m:
        return ""
    body = m.group(1)
    f = re.search(r"````\n(.*?)\n````", body, re.S)
    return f.group(1) if f else body.strip()


if sys.argv[1] == "--text":
    p = open(sys.argv[2], encoding="utf-8").read()
    r = open(sys.argv[3], encoding="utf-8").read()
else:
    md = open(sys.argv[1], encoding="utf-8").read()
    p, r = section(md, "USER INPUT"), section(md, "ASSISTANT RESPONSE")

print("| prompt chars | reply chars | est. prompt tokens | est. reply tokens | label |")
print("|---|---|---|---|---|")
print(f"| {len(p):,} | {len(r):,} | {len(p)//4:,} | {len(r)//4:,} | ESTIMATE (chars/4, lower bound) |")
