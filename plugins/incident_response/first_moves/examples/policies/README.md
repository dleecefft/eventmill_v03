# Example policies

`pack/policy.json` decides how First Moves turns an assessment into a
recommendation. It is optional; with no file the defaults apply (floor `off`,
unknown targets `contain_unless_protected`, block `24h`, disruptive actions need `evidence`). Copy one of these over
`policy.json` in your pack, or use it as a starting point.

| File | Floor | Unknown targets | Use when |
|---|---|---|---|
| (default) `pack/policy.json` | off | contain unless protected | No rule acts alone. High confidence and proof are both needed to isolate, take down or reset; anything not marked protected may be contained, marked "not in prep" |
| `floors_host_telemetry.json` | host_telemetry | contain unless protected | You trust some rules enough to automate them, but only on host evidence |
| `floors_any_match.json` | any_match | contain unless protected | Every alert source is host telemetry. An outsider can trigger it with words in a URL otherwise |
| `hold_for_lead.json` | off | hold for lead | Early adoption: nothing unknown is contained without the incident lead |
| `postures.json` | off | hold for lead; contain unless protected in high alert | You want to be careful on normal days and faster when it matters |
| `allowlist_only.json` | off | allowlist only | Owners have marked what is safe to contain; everything else is investigate |

## Calibrate for your organisation

There is no setting that suits everyone. Sit down with the incident lead and the owners of
your most important systems, run `check_pack`, and agree each line it prints under
"Response settings". Four questions settle most of it:

1. **A system nobody labelled looks compromised at 3 a.m. Who decides?** `hold_for_lead` is
   careful, but slow if one person is on call. `contain_unless_protected` is fast.
2. **What changes when threat intelligence says you are a target?** Put that in a posture
   called `high_alert`: a shorter wait, or fewer calls first.
3. **When does an outage hurt most?** Quarter end, a launch, a change freeze. Put that in
   `sensitive_period`.
4. **Who may switch posture, and when does it end?** Fill in `approved_by` and `until`. A
   high alert that nobody ends becomes the normal setting by accident.

If `unknown_target` is missing from your file, `check_pack` and every card say it has not
been decided.

## The settings

**`contain_on_sight_floor`**: what a pack rule with `default_decision:
contain_now` and `signal_origin: host_internal` does.

- `off`: nothing by itself. The card notes that the rule is contain-on-sight,
  and the model's assessment and the other gates decide.
- `host_telemetry`: the rule raises the card to contain when code parsed the
  alert as host telemetry (EDR, process or file events), even at lower
  confidence, with no model or without proof. The card labels it "pack floor (automatable)".
- `any_match`: any keyword match raises it, whatever the source.

A floor still respects protected targets, approvals, permitted actions and the
budget. Floor rows are candidates for automation in your SOAR or EDR: they are
the cases where the organisation has already decided, so nobody needs to think.

**`unknown_target`**: what happens to a containment action on a target the pack
does not know.

- `contain_unless_protected`: recommended, marked "not in prep, verify". The
  policy is "label your stuff or it may be contained"; containing the wrong thing
  is noticed and reported, holding the right thing costs minutes.
- `hold_for_lead`: the action goes to the incident lead.
- `allowlist_only`: only pack systems whose `permitted_actions` include the
  action; everything else becomes the next check.

**`disruptive_action_proof`**: what releases isolation, a takedown or a reset.

- `evidence`: a line that shows an attacker, or the answer of the employee or owner. No
  labels are needed for this to hold.
- `model_confidence`: the model's high confidence is enough. Faster, and it can interrupt
  harmless work: a quarterly finance copy was isolated this way in a live test.

One system can be faster than the rest. Its owner adds
`"pre_approved": {"actions": ["edr_isolate_host"], "by": "portal_owner"}` to it in
`systems.json`.

**`ask_minutes`**: how long to wait for that answer. After it, the incident lead decides.

**`posture`** and **`postures`**: named sets of changes to the settings above. Set `posture`
in the file for everyone, or use `alert --posture high_alert` for one case; `result` keeps it.

Protected targets (`do_not_disrupt` on a system, or the `protected` list in
`systems.json`) are never contained under any setting.
