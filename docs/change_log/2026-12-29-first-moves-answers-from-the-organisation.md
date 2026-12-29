# First Moves 0.6.0: answers from the organisation

**Why.** In the finance test the model asked for a change ticket. The tester pasted one, as a
playbook would have them do, but no `--from` value fitted, and the card had offered a Splunk
search for a question no log can answer. The harmless sequences also showed only the replies
that settle a case. Real lookups often come back empty.

**Changed**

- `result --from org`, for a person or a company record. It adds no evidence type, no targets
  and no sighting, and leaves the last card's evidence standing.
- Only a denial can release a held action. Before this, any line of an answer could be quoted
  as a check that went against the user, "no record found" included.
- No answer, or a yes by chat or mail, leaves the question open. A written yes cannot clear
  with high confidence.
- `lookups` in `contacts.json`: where to ask, and how long it takes. A card can name one as
  its check. `check_pack` reports when there are none.
- A check that asks a person or a record no longer shows a log delay.
- Seven walkthroughs and 41 example answers. `refresh_alert_times.py` moves the answers with
  the events; `--answers` prints them.

**Checked.** Scripted replies only, no model call. Every answer is tested: no line of a
non-denial releases anything, and every denial releases what was waiting.

**Limits**

- Denials, unanswered calls and written replies are recognised by English phrases. If the
  wording is missed, the action stays READY.
- Code cannot tell whether an approval covers what happened, or who really spoke. The model is
  told to say what an approval leaves out.
- The "reasonable card" columns are our expectation, not recorded output.
