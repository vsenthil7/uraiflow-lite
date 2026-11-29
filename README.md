# UraiFlow Lite — Tamil-first Conversation-to-CRM agent

**Live demo:** https://app-g4fx0dnqrcw1.appmedo.com
**Event:** JarvisLabs × Tamilpreneur Buildathon, Chennai, 29 Nov 2026
**Team:** AT Team (Omshakti)

> "Every missed call is a lost sale."

![UraiFlow Lite demo](demo/uraiflow-lite_demo_v001_20261129_1310.gif)

Full documentation: [docs/ufl-lite_claude_solution-doc_v001_20261129_1310.md](docs/ufl-lite_claude_solution-doc_v001_20261129_1310.md)

## Problem
Tamil Nadu SMEs (textile shops, caterers, CA offices, small BPOs) get leads on calls, WhatsApp voice/text and visiting cards, mostly in Tamil or Tanglish. Almost none of it reaches a CRM. Staff spend about 10 minutes per lead retyping, and hot leads are lost.

## What it does
Paste a chat, speak in Tamil or English, or upload a photo of a visiting card or bill. In seconds you get:
1. Bilingual summary (English + Tamil)
2. Lead card: name, phone, business, product, quantity, budget, location, deadline, hot/warm/cold, score 0–100
3. Next actions with due dates
4. Ready-to-send WhatsApp reply in the customer's own language
5. Zoho CRM Leads JSON (copy/download) + leads board with CSV export
6. Live metrics: leads captured, avg seconds per lead, minutes saved, % fields auto-filled

## Technical approach (Jarvis Labs Token Factory)
- One OpenAI-compatible endpoint; base URL, API key and model set in **Settings**
- **Qwen 3.8**: Tamil/Tanglish understanding + vision (cards, bills, handwritten notes), strict JSON output
- **DeepSeek V4.1**: reasoning for lead scoring and next-best-action
- **GLM-5.3 / Gemma 4**: low-cost routing for simple messages
- JSON mode for the CRM schema; tool calling next (`push_to_crm`, `schedule_followup`, `draft_whatsapp`)
- **Demo mode** (no key): three real sample conversations return hand-written results, so the demo never fails

## Measured in the live demo (sample 1, Tamil WhatsApp)
- Lead filed in **1.1 s**, **100%** fields auto-filled, Hot / score 92, ~10 min saved

## Scalability
Multi-tenant SaaS: every SME is a tenant. Pay-per-token open models keep cost per lead in paise. First pilot: IPBS (AT Team BPO, Tamil Nadu), then Tamilpreneur member businesses. Roadmap: Zoho/HubSpot connectors, dialler call recording, WhatsApp Business, more Indian languages.

## Built with
Prompt-to-app build on MeDo, orchestrated by Claude. Part of the UraiFlow platform.
See `docs/` for the pitch and the 3-minute demo script.

