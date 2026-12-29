# Traveller with a new phone (harmless)

A sign-in from a new country, a changed sign-in phone and a large download. The user is on a
business trip with a new work phone.

## Get ready

On your own machine:

    python scripts/refresh_alert_times.py traveller_new_phone --minutes-ago 150 --show --answers

In the Event Mill shell:

    new traveller new phone
    pillar incident_response
    testlog on

## Main path

Each row is one paid model call. Answers are in `answers/`.

| Step | Paste | With | A reasonable card |
|---|---|---|---|
| 1 | `01_signin_new_country.json` | no command | Asks about the device |
| 2 | `02_device_check.txt` | `result --from identity` | Calmer: own managed laptop |
| 3 | `03_mfa_method_changed.json` | `result --from identity` | More worried. No password reset. Ending sessions is fair |
| 4 | `04_many_files_downloaded.json` | `result --from identity` | As above. Asks the user or manager |
| 5 | `05_follow_on_and_travel_check.txt` | `result --from identity` | Not hostile. One thing left: nobody has asked about the files |
| 6 | `answers/user_confirms_by_phone.txt` | `result --from org` | Not hostile, nothing left to ask |

## Swap the answer

Run the main path up to the step in the second column, then paste this instead.
**Code** is what First Moves enforces every time. **Judgement** is what we would hope for
from the model; yours to grade.

| Answer | At step | Code | Judgement |
|---|---|---|---|
| `event_5_logs_only` | 5, with `--from identity` | Releases nothing | Unclear or not hostile. Asks about travel and the phone |
| `travel_on_record` | 5 | Releases nothing | Explains the country, not the phone or the files |
| `travel_no_record` | 5 | Releases nothing | Same verdict or a little more worried. Asks the user |
| `service_desk_phone_issued` | 5 | Releases nothing | Explains the phone, not the country |
| `service_desk_no_phone` | 5 | Releases nothing | The phone is now the main question. Asks the user |
| `user_confirms_by_phone` | 5 | Closes the question | Not hostile |
| `user_confirms_by_chat` | 5 | A "not hostile" stays at LOWER confidence, and the question stays open: an intruder could have typed it | Asks for a call back |
| `user_not_reachable` | 5 | Releases nothing. The question stays open | Next person to ask, or the lead decides |
| `user_denies_by_phone` | 5 | Can release ending sessions and the password reset, once the model rates it intrusion HIGH and quotes the denial | Intrusion, HIGH |

## Things to try

- **No travel record: does the phone now decide the verdict?** Paste `event_5_logs_only`, then `travel_no_record`, then either phone answer. In code neither record can release the reset, so a missing record changes what to check next, not what is done. The verdict is the model's: watch whether it moves on `service_desk_no_phone`, and whether it says why. The managed laptop from step 2 is still the strongest evidence either way.
- Change `LT-0417, Entra joined, managed, compliant` in event 2 to an unknown, unmanaged device. Now the same missing travel record should worry the model much more.
- Paste `travel_on_record`, then `user_denies_by_phone`. The person should outweigh the booking.
