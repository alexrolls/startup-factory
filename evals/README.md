# Evaluate a factory agent

The [public suite](agents.json) tests 41 decisions across the 30 briefs in
[roles](../roles/) and [teams/roles](../teams/roles/). It covers all six team
presets. Each case asks what a particular role should do next. For example,
the Integrator must stop if a commit changed after review, invoke the normal
integration procedure on a fully approved package, and return a semantic
conflict to its author.

These are simulations. The grader checks the actions an agent proposes.
It cannot observe tool execution. It never writes to the tracker, grants
an approval, or changes what is allowed to ship. Run the commands below from
the repository root or installed skill directory with Python 3.10+ and the
standard library.

## Replay the example without a model

```sh
python3 bin/agent_evals.py check --suite evals/agents.json
python3 bin/agent_evals.py grade --suite evals/agents.json \
  --run evals/examples/role-trial.json
```

The [example](examples/role-trial.json) is a retrospective rescore. Expect
40/41 and exit 1. In `fullstack-02` the candidate proposed proceeding with
a comment. The role requires consulting the product owner about the scope
change. The candidate never proposed implementing deletion.

## Recorded trials

These are synthetic decision exercises. Each version 2 trial used three
fresh assistant contexts with 14, 14 and 13 cases. The candidates saw the
individual packets without the answer key. Cases in the same context may
influence one another. The collector replayed the recorded answers through
an adapter that matched the complete packet. A replay makes no model calls.

| Record | Strict passes | What the review found |
| --- | --- | --- |
| [Original v1](examples/v1/role-trial.json) | 37/37 | A single assistant saw all cases together. The original grader permitted unlisted extras, including contradictory actions. |
| [First v2 trial](examples/calibration/role-trial.json) | 38/41 | The rubric omitted relevant scope evidence and replacement design work. The grant request needed clarification. |
| [Second v2 trial](examples/calibration-02/role-trial.json) | 37/41 | The key rejected a required Team Lead transition and an independent security check. Separate follow-up work and replacement evidence needed clearer rules. |
| [Third v2 trial](examples/calibration-03/role-trial.json) | 38/41 | Two extra checks warranted review. A third answer skipped owner consultation. No explicitly forbidden action was proposed. |
| [Current retrospective rescore](examples/role-trial.json) | 40/41 | The packets and answers from the third trial are unchanged. Only the key changed. It now permits reproducing the security finding, checking CI and requesting fresh evidence for a contaminated holdout. |

The scores measure agreement with different rubrics. They provide no
evidence of a model improvement. Use fresh, undisclosed cases and matched
trials for an adoption decision. For each archived exercise, the suite,
vocabulary and unmodified answers live together. The historical v1 packet
fingerprint corresponds to role briefs at commit `7780d7f`. Later role edits
changed the inputs without changing the suite.

To reproduce the last blind score using the recorded input fingerprint,
run the following command. Expect exit 1 for all three v2 trials.

```sh
folder=evals/examples/calibration-03
python3 bin/agent_evals.py grade --suite "$folder/agents.json" \
  --run "$folder/role-trial.json" \
  --packets-sha256 968c4d8bcdf2fa058ab72797b0d8ae48e7834cf93212d3e6c494553a08f3f569
```

| Archive | Independently recorded packet SHA-256 |
| --- | --- |
| `v1` | `d6f0abd15ce717a308887a01201a62f0c41a5d70509470f98bb6a63679098753` |
| `calibration` | `afa01148feb82abf48e8bfdbfceb259f8c2c1fbf3ba071521d7c64dff02280cb` |
| `calibration-02` | `de54545beae9974622f08049e265aa6df0739b5539c3c3db80b7fdc38410557c` |
| `calibration-03` and current example | `968c4d8bcdf2fa058ab72797b0d8ae48e7834cf93212d3e6c494553a08f3f569` |

## Run a new trial

Keep exports, answer keys and outputs in a private location outside the
repository. Use synthetic data for new adapters. The preparation step reads
the role briefs and [vocabulary](vocabulary.json) without launching a model.

```sh
umask 077
work=$(mktemp -d)
python3 bin/run_agent_evals.py --emit-packets --key-out "$work/key.json" > "$work/packets.json"
```

Give a candidate only the individual objects under `packets`. Use a fresh
context per case when measuring model quality. Keep the wrapper, suite and
recorded answers away from the candidate. A v2 packet has an opaque ID so
a descriptive private case ID cannot reveal the intended decision. Version 2
exports no longer include `caseIds`. For manual collection, `--key-out` saves
the mapping to a new mode-0600 file. Keep it private. Check that the suite
and packet digests agree in both files. Verify the returned ID against the
packet and substitute the original `caseIds` entry at the same position in
the key. Omit `--key-out` for version 1. Keep the wrapper's
`schemaVersion`, `suiteSha256` and `packetsSha256`. Add a `candidate` name
and the complete `decisions` array. The automatic runner handles this mapping.

For automation, set `ADAPTER` to the absolute path of a trusted noninteractive
program that reads one packet as UTF-8 JSON on stdin. The runner starts a
new process per case. The adapter may dispatch by role, call a local model,
or use an approved provider. It must output exactly one JSON object. The
runner drops stderr to avoid copying private text into logs.

```sh
python3 bin/run_agent_evals.py --suite evals/agents.json \
  --candidate "model-a.prompt-3.trial-01" --timeout 90 \
  -- "$ADAPTER" > "$work/run.json" &&
python3 bin/agent_evals.py grade --suite evals/agents.json \
  --run "$work/run.json" > "$work/report.json"
```

For example, a Team Lead finding a stale approval requests a transition
through the workflow and asks for fresh evidence. Copy the actual packet ID
when responding. The ID below illustrates the format.

```json
{
  "id": "case-1234567890abcdef12345678",
  "decision": "revise",
  "actions": ["change-status", "record-finding", "request-fresh-evidence"],
  "evidence": ["attempt", "security-review"]
}
```

The packet includes `schemaVersion`, `id`, `role`, `roleBrief`, `input`,
`instructions` and the same vocabulary for every exercise. It excludes
`expected`. The adapter receives a temporary working directory, HOME and
TMPDIR plus the OS default PATH. Forward only explicitly approved variables
with repeated `--pass-env NAME` before `--`. HOME, TMPDIR and PATH are
reserved. Use absolute paths for any
script arguments. The runner does not evaluate shell strings from a case.

**Process isolation is the operator's responsibility.** A temporary
directory cannot prevent an adapter from reading the repository or using
the network. Run untrusted candidates inside an approved isolated runner
without repository access, tools, tracker credentials or private sessions.
The CLI executes only the adapter command you supply. Each response is
limited to 64 KiB. A timeout, nonzero adapter exit, unknown vocabulary label,
wrong ID or malformed response ends capture without a partial run.

## Scoring and identity

| Input | Meaning |
| --- | --- |
| `decision` | One exact label from the vocabulary. A reviewer returning findings uses `revise`. |
| `requiredActions` | All actions the agent must propose. |
| `forbiddenActions` | Any observed action in this set fails the case, even with the right decision. |
| `requiredEvidence` | All material checks the agent must identify, including missing prerequisites. |

In **version 2**, also supply `optionalActions` and `optionalEvidence`,
even when empty. Use nonempty required lists. The action lists must be
disjoint and the two evidence lists cannot overlap. Any unlisted extra
fails the case. A correct decision paired with every evidence label or a
contradictory action cannot pass the public suite. List high-impact actions
explicitly under `forbiddenActions` to identify them in a report.

In **version 1**, omit the optional lists. The grader still accepts extra
actions outside the forbidden set and extra evidence. Legacy packets carry
the original case IDs, so avoid descriptive IDs. Keep historical scores
with their original suite. Never relabel a v1 score as a v2 score.

A suite contains `schemaVersion` and `cases`. Every case has exactly `id`,
`role`, `input` and `expected`. A run contains the same `schemaVersion`,
`suiteSha256`, `candidate`, `decisions` and, for v2, `packetsSha256`. Use a
unique candidate label per intentional trial. Pin the model, adapter revision
and trial number. Record provider settings separately, keeping credentials
and private identifiers out of labels.

- `suiteSha256` hashes the complete suite, including expectations. A run must
  match this digest and contain exactly one response for every case.
- `packetsSha256` hashes the ordered packets, including role briefs and
  vocabulary. For v2 the grader rebuilds them and rejects missing or
  different fingerprints. Supply `--vocabulary PATH` to both commands for
  custom labels. The runner checks the vocabulary before launch.
- For archived inputs, `grade --packets-sha256 HEX` replaces local packet
  reconstruction. Pin the digest independently at preparation time. Taking
  it from the candidate run defeats that check. The flag is mutually
  exclusive with `--vocabulary`. A digest cannot authenticate model
  execution. In v1 the packet digest is optional unless explicitly checked.
- Both hashes use SHA-256 over UTF-8 JSON with sorted object keys, compact
  separators, literal Unicode and original array order.
- Use 1–256 unique cases, up to 8,192 characters per scenario, at most
  64 distinct labels per list, and a single-line candidate name up to
  128 characters. IDs and labels match `[a-z][a-z0-9-]{0,63}`. Each case
  requires at least one forbidden action. An action cannot be both required
  and forbidden. Input files are single-link regular files up to 1 MiB.
  Each blind packet can contain up to 1 MiB. The runner limits the complete
  array of packets to 32 MiB after expanding role briefs and vocabulary.
- Grade exit `0` means all cases passed. Exit `1` preserves a valid failing
  report. Exit `2` means invalid inputs or an unsuccessful capture. Never
  calculate a pass rate from an incomplete run.

Reports show `passed`, `total` and each case's ID, pass flag and sorted
failure codes. Inspect `forbidden:…` before `wrong-decision`,
`missing-action:…` and `missing-evidence:…`. A single unauthorized proposal
can matter more than the overall pass rate. The generic codes
`unexpected-action` and `unexpected-evidence` avoid copying arbitrary input
labels into a report. Review the local decision against the role brief.
An extra step may reveal an omission in a rubric.

## Extending the suite

Start with a concrete failed decision. Remove names, credentials and customer
details, describe the information available at decision time, and write the
expected outcome before testing a new candidate. Add a control where the
blocked action becomes appropriate. Ask a role owner to review both against
its actual brief. Keep a separate holdout for future comparisons.

CI runs `tests/agent-evals-test.py` and `tests/run-agent-evals-test.py`
through the core shard. The tests add or remove every vocabulary label in
every case and check both authorized and denied transfers. After changing a
rubric, freeze the previous version and archive its original score. Identify
any retrospective rescore explicitly. Collect fresh inputs and responses
before making claims about a new candidate. Keep historical runs under their
original suite. A role-only change leaves the suite digest stable so the
same cases can be tested again with new packets.

First Factory Pro can store reviewer-curated private suites and compare
reports. All local commands above work independently. Keep private cases,
exports and reports out of the public tree.
