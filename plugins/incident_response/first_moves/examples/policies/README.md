# Example policies

`pack/policy.json` decides how First Moves turns an assessment into a
recommendation. It is optional; with no file the defaults apply (floor `off`,
unknown targets `contain_unless_protected`, block `24h`). Copy one of these over
`policy.json` in your pack, or use it as a starting point.

| File | Floor | Unknown targets | Use when |
|---|---|---|---|
| (default) `pack/policy.json` | off | contain unless protected | The model's confidence decides; anything not marked protected may be contained, marked "not in prep" |
| `floors_host_telemetry.json` | host_telemetry | contain unless protected | You trust some rules enough to automate them, but only on host evidence |
| `floors_any_match.json` | any_match | contain unless protected | Every alert source is host telemetry (the v0.1 behaviour) |
| `hold_for_lead.json` | off | hold for lead | Early adoption: nothing unknown is contained without the incident lead |
| `allowlist_only.json` | off | allowlist only | Owners have marked what is safe to contain; everything else is investigate |

## The two settings

**`contain_on_sight_floor`**: what a pack rule with `default_decision:
contain_now` and `signal_origin: host_internal` does.

- `off`: nothing by itself. The card notes that the rule is contain-on-sight,
  and the model's high or lower confidence decides.
- `host_telemetry`: the rule raises the card to contain when code parsed the
  alert as host telemetry (EDR, process or file events), even at lower
  confidence or with no model. The card labels it "pack floor (automatable)".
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

Protected targets (`do_not_disrupt` on a system, or the `protected` list in
`systems.json`) are never contained under any setting.
