# T### — YYYY-MM-DD HH:MM Europe/London

## Metadata
- AI: <claude | chatgpt | codex | gemini | perplexity>   (GTP v1.6: one shared field for every AI; the pre-push R2 check reads it)
- Repo: <owner/repo> · branch <main>
- AI / surface / model: <claude | chatgpt | perplexity | gemini | …> · <chat | cloud session | CLI | API> · <model as stated, or unknown>
- Session / page: <id or name>
- Protocol: Git Turn Protocol v1.18
- Read at: <short SHA of main when the turn started>  (v1.2 §2b P6)
- Turn class: live | scheduled | interruption | retrospective
- Started (PC clock): <written by gtp_chat-turn start, never typed>
- Closed (PC clock): <written by gtp_chat-turn close, never typed>
- Hook: LIVE | OFF - Pin: <current | lags | unknown>
- User input fidelity: VERBATIM | PARTIAL | RECONSTRUCTED | UNAVAILABLE
- Assistant response fidelity: VERBATIM (written first, sent unchanged; only `<THIS-COMMIT>` → short SHA) | …

## USER INPUT

````
<exact text, including any time stamps Senthil typed>
````

## INTERPRETATION
<only if it carries information>

## DECISION
<only if a decision was made; say who made it: user-stated / assistant-derived>

## ACTIONS / RESULTS
- <tool / command → result, summarised, no secrets>

## EPISTEMIC NOTE
<anything inferred, estimated, unverified, or missing>

## SIDE FINDINGS -> pending P###
<one line per finding, each with its P-id from `gtp_chat-turn close --side-finding` (gtp_pending-add)>

## USAGE (<MEASURED | USER-STATED | ESTIMATE | UNAVAILABLE — reason>)
| model calls | input | cache read | cache write | output | effective units |
|---|---|---|---|---|---|
| | | | | | |

Usage after this commit goes into the next turn's record.

## ASSISTANT RESPONSE

````
<exact reply as sent>
````

## STATE CHANGE
<only if state changed>

## NEXT / RETURN POINT
<where to continue>
