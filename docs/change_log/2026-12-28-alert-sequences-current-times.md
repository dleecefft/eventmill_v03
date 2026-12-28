# Alert sequences with current timestamps

First Moves is meant for events that have just happened, but the example alerts
carry fixed dates, so every live test ran on old times.

- `scripts/refresh_alert_times.py` copies a sequence of records and moves every
  timestamp by one amount. The first event lands five minutes before the run, and
  the gaps stay the same. It prints when each record is due. Originals are never
  changed.
- `plugins/incident_response/first_moves/examples/sequences/` holds five sequences,
  26 records. Its README says which gaps are reported and which are assumed.
- Tests cover the time shifting and the record files only. No model was called and
  First Moves' answers to these records have not been tested.
- No change to the plugin's code, prompt or pack.
