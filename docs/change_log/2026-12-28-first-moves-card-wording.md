# First Moves: three misleading lines on the card (part of 0.4.0)

The second live run of `cloud_app_to_tenant` gave reasonable direction on all five cards.
Three lines around that direction were wrong. All three are fixed in code. The prompt did
not change, and neither did any containment decision.

- **Lockout warning on an application.** Cards said to disable a compromised application,
  then warned against disabling an account. The warning now ignores applications and
  accounts the attacker created. It still appears for a person's or admin account, also
  when the same sentence mentions an application. Application names come from the pack's
  `protected` list.
- **Paste hint.** Every card said `result --from host`. Each product table now has
  `result_from` (`host`, `identity` or `network`), and the card shows the value for the
  log its check reads. When the log is unclear or mixed it lists the three choices.
  Syslog, Windows security events and Linux login logs are left unclear on purpose:
  they mix sources, or an outsider can write lines in them.
- **Delay note.** An alert pasted before its own event times was told it had no time zone.
  The card now says those times are later than the clock.

The hint is a suggestion. The person pasting still says where the result came from.
