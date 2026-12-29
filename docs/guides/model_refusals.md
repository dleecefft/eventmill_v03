# When a model refuses security work

For SOC managers and detection engineers. Provider facts were read on the providers' own pages on 2026-12-22; check them again before you rely on them.

## The short version

AI providers block some requests that look like attack work. Alerts, malware strings and exploit payloads can look exactly like that, so defenders get blocked too. Plan for it before an incident:

1. **A refusal says nothing about the alert.** It is not "clean" and it is not "malicious".
2. **Test your own alert types** on each model you plan to use, and count the refusals.
3. **Apply for verified access early.** Approval can take days, and it reduces blocks rather than removing them.
4. **Keep a path that needs no model.** First Moves still prints a card from your pack rules.

What we saw: Gemini 4 Carbon blocked 8 of the 20 First Moves example alerts and gave no reason. Gemini Helium answered all 20.

## What Event Mill does

- Reports the refusal on screen, with the provider's reason.
- Does not retry it, and does not send it to another model or provider. You choose that with `use`.
- Stops `threat_report_analyzer` and `threat_intel_ingester` at the first refusal. They do not send the report again as text, and they do not return a partial result.
- Records it in `workspace/logs/refusals.jsonl`, always, even with `testlog` off. The file has no prompt or alert text in it. A provider's own message is kept, up to 500 characters.
- `testlog status` counts refusals by model, tool and reason. `testlog export` copies the file with the others.

On Cloud Run the file is lost when the instance recycles, unless you export it. A warning with the refusal ID, model, provider and reason also goes to Cloud Logging.

| Field | Use |
|---|---|
| `reason` | The provider's own code, unchanged |
| `explained` | `false` when the provider gave only a catch-all, such as Google's `OTHER` |
| `message` | The provider's explanation, if it sent one |
| `stage` | `prompt`: never answered. `reply`: stopped part-way |
| `model`, `tool`, `pillar` | Where it happened |
| `provider_request_id` | Give this to the provider's support team |
| `request_id` | With `testlog` on, finds the full input in `turns.jsonl` |

## Let the reason decide the next step

| Reason | What it tells you | Next step |
|---|---|---|
| Anthropic `cyber`, OpenAI `cyber_policy` | The provider's cyber safeguard fired | Apply for verified access. Appeal clear mistakes with the request ID |
| Google `OTHER` | Blocked, cause unknown | Do not assume it was a cyber rule. Send it again to see if it is consistent, then compare another model on purpose |
| Google `PROHIBITED_CONTENT` | A fixed filter that cannot be adjusted | Check what the input contains |
| Another named policy | A different rule fired | Read the message. Cyber verification will not help |

Event Mill prints advice that follows this table. It does not act on the reason by itself.

## Verified access

| Provider | Program | Worth knowing |
|---|---|---|
| Anthropic | [Cyber Verification Program](https://support.claude.com/en/articles/14604842-real-time-cyber-safeguards-on-claude) | One application per organisation, three tiers. Target reply: two days for Defense Access, two weeks for Red Team Access. **Data retention is required** |
| OpenAI | [Daybreak Trusted Access](https://help.openai.com/en/articles/20001259) | For internal use only. An API organisation owner turns it on for a project, and each request must ask for it; `openai_cyber` does that. Model refusals can still happen. Support cannot override a failed verification |
| Google | None found | The [Gemini](https://aistudio.google.com/docs/safety-settings) and [Vertex AI](https://docs.cloud.google.com/vertex-ai/generative-ai/docs/multimodal/configure-safety-filters) safety pages mention no route for security work. Ask your Google contact |

### Using a verified key

Create the key **inside** the verified account or workspace. A key made elsewhere does not carry the approval.

| Provider in Event Mill | Key variable | Light | Heavy |
|---|---|---|---|
| `anthropic_cyber` | `ANTHROPIC_CYBER_API_KEY` | `claude-sonnet-5-6` | `claude-opus-5-6` |
| `openai_cyber` | `OPENAI_CYBER_API_KEY` | `gpt-5.6-terra` | `gpt-5.6-sol` |

`openai_cyber` names older models than `openai`. OpenAI's [Daybreak guide](https://developers.openai.com/api/docs/guides/daybreak) requires Red approval for GPT-6.1 and later; these two accept Blue or Red (read 2026-12-29).

OpenAI says that from 2027-01-19, a request that does not mention the program will use the highest access its project has. After that date, keep the standard `openai` key in a project without Daybreak if you want to compare the two.

Add the provider to `EVENTMILL_LLM_PROVIDERS`, check it with `providers probe <provider>`, then choose it with `use <provider> for <tool>`. Event Mill never switches to it by itself.

Have your legal and privacy teams read the retention terms first: enrolling can change what the provider keeps of your incident data.

## Changing prompts

Wording can cause needless blocks, and making the defensive purpose clear is fair. Hiding what the content is, or splitting it up to get past a safeguard, is not: it can break the provider's terms and put your access at risk. Collect reasons first, then change one thing at a time and measure it.
