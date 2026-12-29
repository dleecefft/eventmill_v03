# First Moves 0.4.2: an alert is not an answer, and Conditional Access comes last

**Why.** The second live run of `traveller_new_phone`, on 0.4.1, still advised a password
reset at cards 2 and 3, and now an address block through Conditional Access as well.

**What went wrong**

- Card 1 asked the right question: is this the user's usual, managed device? The next paste
  was another alert, and card 2 dropped the question.
- To release the reset, the model gave the reason "not_cleared" and quoted the new alert.
  Code only checked that the line existed.
- The pack rated every address block as low disruption, whatever control makes it.

**Changed**

- `card.py`: another alert (recognised by its title and severity) can no longer count as a
  check result for a reset. "Password exposed" needs a line that says so.
- `card.py`, `prompt.py`: a question left unanswered stays on the card and in the prompt.
- `pack/systems.json`: `last_resort` on the Conditional Access control. ADR 0003, decision 7.
- `traveller_new_phone`: the device check is event 2.

**Limits.** Raw log lines, or a record with no severity or title, are read as a check
result. Code can tell that a quote is not from an alert, not that the model understood it.

**Checked without a model.** Replaying that run, cards 2 and 3 end sessions only. The new
order and prompt have not been run with a model.
