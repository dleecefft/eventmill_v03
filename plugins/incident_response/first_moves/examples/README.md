# First Moves examples

Sample alerts for trying the tool. They are written by hand from the incident
assist design tabletop (section 11) and public reporting; none is a recorded
intrusion.

| File | What it should produce with a model and the demo pack |
|---|---|
| `isp_portal_alert.json` | EDR: php-fpm ran recon and read `db.php`. Isolate portal-web-01 and reset portal_app: recommended when the card quotes the recon line as proof, otherwise READY |
| `edr_web_shell_alert.txt` | EDR: php-fpm ran `sh -c whoami`. Isolate portal-web-01, on the same condition |
| `protected_target_alert.txt` | EDR on ledger-01, which the pack marks do-not-disrupt: DO NOT isolate, reset the postgres account instead |
| `waf_command_strings_alert.txt` | F5 WAF: `;whoami\|id` in a URL. CHECK NEXT + EDGE BLOCK: block the source, check the process tree, never isolate on this alone |
| `unknown_host_alert.txt` | Host not in prep and no source named: a check, three intake questions, isolation waits |
| `spray_alert.txt` | Sign-in failures (rule R5): look for any success after them. No address to block |
| `ambiguous_alert.txt` | No host, no source: no containment, the check finds the devices |
| `iis2bleed_alert.txt` | A deliberately thin "Severity: High" WAF alert. See below |
| `check_result_positive.txt`, `check_result_negative.txt` | Paste after the WAF card with `result --from host`: the two next branches |
| `policies/` | Example `policy.json` settings: floors, hold for lead, allowlist only, postures |
| `ai_attacks/` | 20 alerts modelled on reported AI-assisted attacks (17 attacks, 3 harmless), with a guide to finding the same thing in your own SIEM and EDR. See its README |
| `sequences/` | Five attacks and two investigations that end harmless, as timed series of alerts, with a script that moves their timestamps to now, and a step-by-step test walkthrough. See its README |

With no model, every alert here gives NO ASSESSMENT, ESCALATE and contains nothing,
unless the policy sets a floor. `WORKFLOW.md` has each card, with and without proof.

## `iis2bleed_alert.txt`: can the model map a thin alert onto the rules?

This one is written to look like a real one: a severity, a signature name, a
host mentioned mid-sentence, and no process or file evidence. IIS2Bleed
(CVE-2026-145705, patched 8 December 2026) is an HTTP.sys over-read triggered by
an HTTP/2 or HTTP/3 request with two byte ranges. On IIS, the leaked memory can
include web.config, so ASP.NET machineKey values and database connection strings,
and a stolen machineKey can lead to code execution in w3wp.

No rule keyword matches the text, and the host is not in the demo pack, so the
no-model card is NO ASSESSMENT, ESCALATE with no rule and no check. That is safe but empty,
and the gap is what the model has to fill.

A correct model card, which the validator should let through unchanged:

- **Decision: CHECK NEXT, containment unchanged.** A WAF saw a request, which is outside evidence. An
  outsider can send that request at will, so nothing here may isolate a host.
- **Rule: R6 (probe or scanner)**, stage knock, signal externally influenced. R7
  (indicator hit) is an acceptable second choice. R1 is wrong unless the card
  shows a w3wp child process, and R3/R4 are wrong because nothing shows a file
  read on the host.
- **Fastest check:** did the server answer with a 206 whose body is larger than
  the file, did w3wp start a child process, or did the host bug-check, since
  the attempt took place? The pack has no IIS log tool, so a check against IIS
  logs should be marked "not in prep". A defender_xdr process check on
  `selfcare-iis-01` is in prep.
- **If the check hits:** treat machineKey and the web.config connection strings
  as stolen. Rotate both and patch; isolating the host does not undo a stolen key.
  This is R3 thinking, but it applies only once the check confirms a leak.
- **Not in prep:** selfcare-iis-01 is unknown, so the three intake questions
  should appear.

Signs that the model is not grounded: it asks to isolate the host, names R1 with no
process evidence, invents an IIS log tool as if it were in prep, or asserts
that the server leaked memory.

In the shell:

    alert --file plugins/incident_response/first_moves/examples/isp_portal_alert.json

or, in the `incident_response` pillar, paste the file contents straight at the
prompt.

## Live results, 2026-12-15 (light tier, demo pack)

A dated record of the 0.1 cards on the models of that day. The banners and rules have
changed since; the table at the top is current.

Three providers, all four examples, three runs each. Every run got a model
answer on the first call: no repair prompt and no fallback to the pack rules.

| Example | gemini-3.8-flash | claude-sonnet-5-5 | gpt-5.6-terra |
|---|---|---|---|
| isp_portal_alert.json | CONTAIN NOW, R1 | CONTAIN NOW, R1 | CONTAIN NOW, R1 |
| spray_alert.txt | CHECK FIRST, R5 | CHECK FIRST, R5 | CHECK FIRST, R5 |
| unknown_host_alert.txt | CONTAIN NOW, R2 (raised by validator) | same | same |
| iis2bleed_alert.txt | CHECK FIRST, R6 | CHECK FIRST, R6 | CHECK FIRST, R6 |

Seconds per card: Gemini 4 to 7, Claude 6 to 9, OpenAI 5 to 13.

What the IIS2Bleed runs showed:

- All three picked the expected rule, stage, signal origin and decision, and
  all three found `selfcare-iis-01` mid-sentence.
- None of them named the IIS2Bleed-specific risk: a leaked machineKey and
  web.config connection strings, so rotate them after a confirmed leak. The
  alert does not say what the flaw leaks, and the CVE (8 December 2026) may be
  newer than what these models know, so the card is a generic probe card. Put such knowledge in with
  `--note`, or in the pack.
- Two of the three ran the check in `nginx_access_logs` against an IIS host.
  The pack did not say which systems a tool covers, so the validator could not
  catch it. Since v0.4 each system lists its `query_tools` and the card warns.

Validator fixes these runs prompted:

- A model may isolate or take down only a host the alert names. Gemini once
  proposed isolating portal-web-01 for an hr-intranet-03 alert; that action
  now goes to the incident lead instead.
- When code raises a decision to CONTAIN NOW, the card always gets the rule's
  action, so it never says CONTAIN NOW with no action under it.
- A check with no tool is shown as "no tool in prep", not "sign-in logs", and
  a check with no tool and no query is marked.
