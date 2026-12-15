# First Moves examples

Sample alerts for trying the tool. They are written by hand from the incident
assist design tabletop (section 11) and public reporting; none is a recorded
intrusion.

| File | What it should produce with the demo pack |
|---|---|
| `isp_portal_alert.json` | CONTAIN NOW: isolate portal-web-01 (rule R1); next moves name subscriber_db credentials and the app-tier peers |
| `spray_alert.txt` | CHECK FIRST (rule R5, externally influenced): look for any success after the failures |
| `unknown_host_alert.txt` | Host not in prep: stage moves, "not in prep" and three intake questions |

In the shell:

    alert --file plugins/incident_response/first_moves/examples/isp_portal_alert.json

or type `alert`, paste the file contents, and finish with a line holding only `.`
