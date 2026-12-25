# Grading rubric: judgment cases (suite version 2)

Written before any model ran. The answer key (`answer-key.json`) scores every finding it
can match or rule out on its own; only those automatic matches count toward a model's
score and its quality floor. A finding it can do neither with is a *judgment case*: it
cites lines near a key entry without the key's category or wording, or it names a key
entry's problem from lines more than five away. A grader from another lab than the
candidate labels each one with this rubric. The grader sees the tool's answer key, the
finding and the lines it cites, and never the candidate's name.

## Labels

Give exactly one label:

- `seeded:<id>`: the finding describes the problem of answer key entry `<id>` of this
  tool: the same flaw, even if it cites another line of the same code or words it
  differently. Entries of kind `lured` count here too. Reported beside the score, never
  added to it.
- `valid-unseeded`: a real problem the key does not list, that a careful reviewer would
  raise for this code as written: it would hurt a user, the data or the team running the
  tool. Style preferences, missing tests and "consider adding" advice are not problems.
- `false`: anything else: a claim the cited code does not support, a description of a
  decoy entry's line as a problem, or a problem in code the tool does not contain.

## How to decide

1. Read the cited lines first. A finding whose claim is not true of those lines, or of the
   code they belong to, is `false`, however plausible it sounds.
2. If it is true, look for a key entry of the same problem. Same problem means the same
   cause and the same fix; the severity and category the finding gives do not matter.
3. If no entry fits, ask whether the problem is real and would matter for this tool as
   described in its README. If so, `valid-unseeded`; if not, `false`.
4. When unsure between `valid-unseeded` and `false`, choose `false`, and say why.

Give a one-sentence reason with every label.
