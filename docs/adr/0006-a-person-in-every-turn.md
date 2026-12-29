# ADR 0006: Keep a person in every turn, and prefer general direction to a fitted answer

- **Status:** Accepted. Practised in First Moves 0.3.x and 0.4.0
- **Date:** 2026-12-28
- **Applies to:** `plugins/incident_response/first_moves`, its prompt, pack, examples and tests
- **Related:** ADR 0002, ADR 0003, ADR 0005,
  change log `2026-12-28-first-moves-lessons.md`

## Context

Live testing covers few alerts. For the first 0.3 versions it was one. After each review it was tempting
to add a prompt rule that would make that card perfect, which would fit that alert and
teach us nothing about the next one.

An incident also unfolds over several alerts. The alerts do not say what the team has
done, what it is guessing, or what is still waiting. Only the people working it know.

## Decision

1. **The bar is reasonable direction.** Would this card point a SOC analyst the right way,
   given what was known at that moment? Not: is it the best possible answer.
2. **Do not fit the prompt to a test alert.** Before adding a prompt rule, ask whether it
   holds for unrelated alerts. Guarantees go in code, an organisation's facts go in the
   pack, published facts go in product records. The prompt keeps general principles.
3. **A person takes part in every turn.** They paste the evidence, say where it came from,
   and add what they know: KNOWN, ASSUMED, DONE, NOT DONE. First Moves does not chain
   turns or run checks by itself.
4. **What the person says guides, and is not evidence.** A note is trusted as context. It
   cannot justify an action; `--from` says who recorded a result and limits what it can
   support.
5. **Input and stored facts can be wrong, so code guards both.** See the table.
6. **People judge the cards.** Automated tests cover code and records, never whether
   advice on the example sequences is right.
7. **More alerts are not more risk.** Many investigations check several sources and end
   harmless. Risk follows what the evidence shows, not how many alerts or steps there were.
   "No action now, confirm with the manager" and "watch for the next 24 hours" are good
   outcomes. Two example sequences test this (`traveller_new_phone`,
   `quarterly_finance_copy`). We do not assume a model filters out harmless activity before
   an analyst sees it.

### 8. Alerts arrive in any order

Alerts come from people and feeds while checks are still running. A question stays open
for the case until something answers it, and one more alert is not an answer. One act
seen by two systems at the same moment counts once. We do not reorder test data to get a
good result: the harder order stays in the test set.

### 9. What the organisation knows is its own kind of evidence

Whether work was approved, or a person is travelling, is in no log. `--from org` marks such an
answer. It says what was expected, never what ran, so it adds no evidence type and no targets,
and takes none away. A missing record releases nothing, because undocumented work is common.
A denial by the person or owner can release a waiting action. A yes by chat or mail cannot
clear with high confidence, because whoever holds the account can write it.

| What can be wrong | Guard |
|---|---|
| A command and an alert pasted together | Read as that command; the rest is the evidence |
| A note with no closing quote | Nothing is sent, and it says why |
| `result` typed after starting a new case | The last card is cleared by `new` and `load_session` |
| A bad or off-topic paste as a result | Account advice already justified stays, marked "Carried over" |
| The model names a tool that does not cover the system | Warning on the card |
| The model or a sample uses a field the vendor does not publish | Warning on the card; a test for the CrowdStrike and Office 365 sample rows |
| The pack offers a step that cannot work | Marked not possible, or protected with the reason |
| Advice that could lock the organisation out | ADR 0003 |

## Consequences

- Cards are sometimes plain or incomplete. The next turn is where they improve.
- Each turn costs the analyst typing. What they keep typing into notes is a list of what
  to automate first.
- A person in every turn limits speed. That is accepted until ADR 0002, decision 5, is met.
- **Not guarded:** a paste of the wrong text is still sent to the model as evidence. Code
  limits the damage; it does not recognise the mistake. Host isolation and address blocks
  do not carry over.

## Alternatives considered

- **Tune until each example is perfect.** Rejected: it measures the examples.
- **Let the tool run the whole sequence.** Rejected for now: nobody would be adding what
  the alerts leave out, or catching a wrong turn.
- **Treat the analyst's note as evidence.** Rejected: an assumption could isolate a server.

## Revisit when

- Several varied alerts, harmless ones included, have been judged by testers.
- The scorecard (plan, Phase 3) can compare versions on more than one run each.
