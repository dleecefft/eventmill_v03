# First Moves 0.3.5: fixes from the first full sequence test

One live run of `web_app_to_database`. The faults are general, not wording for that alert,
and the prompt instructions did not change.

- **Database check.** Rule R3 counted only rows from another host, so an attacker working
  from the application server itself read as a clear result. It now returns everything
  the application's account did and every account tried from that server, failures
  included, and says such rows never clear it. It compares names in upper case, as Oracle
  stores them; `oracle_audit` carries that note for queries the model writes.
- **Contact.** A stored account named only the owner of the system that stores it. It now
  names first the people who run the system the account logs in to, who can reset it or
  end its sessions, and then the owner of the stored copy. One line when they are the
  same team. New field: `account_owner`.
- **Decision text.** When some proposed actions are held, blocked or impossible, the
  decision says what to do now and what not yet, before the model's own reason. A
  repeated reason is printed once.

Existing packs keep working, but keep their old copy of rule R3: copy the new check over.
