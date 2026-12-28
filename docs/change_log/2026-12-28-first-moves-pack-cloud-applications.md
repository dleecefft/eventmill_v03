# First Moves demo pack: cloud applications

A live run of `cloud_app_to_tenant` advised ending an application's Entra ID sessions.
Microsoft's `revokeSignInSessions` works on users, so the application would have kept its
access while the case said it was cut off.

- `end_sessions` is no longer possible on `msp_backup_app`. `mspbackup-connector` and
  `n8n-m365-connector` are listed under `protected` as applications: the card says DO NOT
  end sessions, and to ask for the app to be disabled in Entra ID, with what stops.
- The steps for a stored credential say to disable the application first, remove any
  secret or role the attacker added, and not delete the application.
- The Conditional Access control says it does not cover third-party or multi-tenant apps.
- The address block step names the control on the card, not always the edge firewall.

**Why there is no "disable" action:** it could be aimed at a person's account and lock the
organisation out. It would need a check in code that the target is an application.

See also `2026-12-28-first-moves-account-advice-carries-over.md`, from the same run.

Sources: Microsoft Learn, "user: revokeSignInSessions", "Conditional Access for workload
identities" and "Continuous access evaluation for workload identities".
