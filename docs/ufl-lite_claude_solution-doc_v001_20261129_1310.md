# UraiFlow Lite — Solution Documentation (v001)
JarvisLabs × Tamilpreneur Buildathon · Chennai · 29 Nov 2026 · AT Team

Live app: https://app-g4fx0dnqrcw1.appmedo.com
Demo video: [demo/uraiflow-lite_demo_v001_20261129_1310.gif](../demo/uraiflow-lite_demo_v001_20261129_1310.gif)
3-minute script: [ufl-lite_claude_demo-script-3min_v001_20261129_1258.md](ufl-lite_claude_demo-script-3min_v001_20261129_1258.md)

## 1. Problem statement and users
- **Users:** Tamil Nadu small businesses: textile shops, caterers, CA/accounting offices, small BPOs and call centres.
- **Problem:** Leads arrive as phone calls, WhatsApp voice/text and visiting cards, mostly in Tamil or Tanglish. They are not captured in any CRM. Staff spend ~10 minutes per lead retyping notes; hot leads go cold.
- **Why now:** Open models on Token Factory make Tamil understanding, vision and JSON extraction cheap enough (paise per lead) for a small shop.

## 2. Solution: what the user does
1. Opens the app on phone or laptop (no login).
2. Gives input in one of three ways:
   - **Conversation:** paste a WhatsApp chat or call transcript, or tap **Record voice** (Tamil ta-IN / English en-IN, live words).
   - **Photo:** upload a visiting card, bill, invoice or handwritten note.
   - **Samples:** one-click real examples (Tamil saree order, English GST call, Tanglish catering).
3. Gets five cards in seconds: bilingual summary, lead card with Hot/Warm/Cold and a 0–100 score, next actions with due dates, WhatsApp reply in the customer's own language, and Zoho CRM Leads JSON.
4. Every lead lands on the **Leads board**: filter Hot/Warm/Cold, export CSV.

## 3. Architecture
```
 Input (text | voice | photo)
        │  Web Speech API (ta-IN / en-IN) for voice
        ▼
 Prompt builder ── strict JSON schema (lead, actions, reply, zoho)
        │
        ▼
 Jarvis Labs Token Factory  (OpenAI-compatible /chat/completions)
   base URL https://models.jarvislabs.net/v1
   ├─ glm-5.3 / qwen        → Tamil/Tanglish extraction, JSON mode
   ├─ vision-capable model  → cards, bills, handwritten notes
   └─ deepseek              → lead scoring and next-best-action
        │   (no key or API error → Demo mode fallback)
        ▼
 Output cards  →  Leads board (browser storage)  →  CSV / Zoho JSON
 Live metrics: leads, seconds per lead, minutes saved, % fields filled
```
- **Settings:** base URL, API key and model are entered in the UI (no code change). The key is stored only in that browser.
- **Demo mode:** with no key, the three samples return hand-checked results so a live demo never fails.

## 4. Token Factory features used
| Feature | Where |
|---|---|
| OpenAI-compatible chat completions | All extraction calls |
| JSON output | Lead schema + Zoho Leads JSON |
| Vision | Photo tab (cards, bills, notes) |
| Reasoning | Lead score, sentiment, next actions |
| Tool calling (next) | push_to_crm, schedule_followup, draft_whatsapp |
| Model choice | Dropdown: glm-5.3, qwen, deepseek, gemma |

## 5. Results and metrics (measured in the live app, demo mode)
| Sample | Language | Time to lead | Fields filled | Rating / score |
|---|---|---|---|---|
| Silk sarees, Madurai | Tamil WhatsApp | 1.1 s | 100% | Hot / 92 |
| Wedding catering, 200 guests | Tanglish WhatsApp | 1.4 s | 100% | Hot / 85 |

- Baseline: ~10 minutes manual typing per lead → about 10 minutes saved per lead.
- With a Token Factory key, the same screens show real model latency; this is the next measurement.

## 6. Scalability plan
- **Multi-tenant SaaS:** each SME is a tenant with its own leads, CRM link and WhatsApp number.
- **Cost:** pay-per-token open models; a cheap model for extraction, reasoning model only for scoring.
- **Distribution:** first pilot IPBS (AT Team BPO, Tamil Nadu, live call/WhatsApp volume), then Tamilpreneur member businesses.
- **Roadmap:** Zoho/HubSpot connectors, dialler call recording, WhatsApp Business integration, more Indian languages, server-side key handling.

## 7. How it was built
- Built in under 30 minutes on the day using MeDo (prompt-to-app), orchestrated by Claude in the browser.
- Part of the UraiFlow platform (Tamil-first conversation capture).

## 8. Known limits (honest)
- Demo mode results are pre-written for the three samples; live extraction needs a Token Factory key.
- Leads are stored in the browser only (no backend yet).
- Tool calling to Zoho is designed, not yet wired.
