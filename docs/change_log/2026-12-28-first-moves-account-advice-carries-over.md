# First Moves 0.3.6: account advice carries over

Two problems in `card.py`, found in a live run of `cloud_app_to_tenant`.

- **A result could undo justified advice.** The code looked for the account only in the
  first alert and the newest result. A bad paste moved a reset the last card had justified
  to "Not now". Now an account action the last card kept stays, marked "Carried over",
  whatever the new result is. The model must still propose it with high confidence, and
  protected accounts stay protected. Hosts and address blocks are not carried.
- **A held action could contradict itself:** "needs identity-confirmed evidence (this card
  rests on identity-confirmed evidence)". It now says the evidence does not show that
  account acting, and that earlier advice still stands.

`alert --note` starts a fresh card, so it carries nothing. A note is guidance, not evidence.
