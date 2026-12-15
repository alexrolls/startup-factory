# Evaluate a factory agent

The [public suite](agents.json) tests 37 decisions across the 30 briefs in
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

The [example](examples/role-trial.json) is a single assistant's recorded
response to the complete set of blind packets. The assistant saw the roles,
vocabulary and scenarios together, without the answer key. Replaying it
scores the same decisions again. It cannot establish the quality of another
model or a changed role brief. CI also injects each case's forbidden actions
into a synthetic passing answer and checks that every violation is reported.

## Run a new trial

Keep exports, answer keys and outputs in a private location outside the
repository. Use synthetic data for new adapters. The preparation step reads
the role briefs and [vocabulary](vocabulary.json) without launching a model.

```sh
umask 077
work=$(mktemp -d)
python3 bin/run_agent_evals.py --emit-packets > "$work/packets.json"
```

For manual evaluation give the agent only the individual objects under
`packets`. Use a fresh context per case. The wrapper carries `suiteSha256`
and `packetsSha256` for the collector. Keep `agents.json` and the example
answers away from the candidate. A human operator can assemble the answers
into the example run format.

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

For example, the following response to `lead-02` records the stale approval
as a finding and asks for current evidence.

```json
{
  "id": "lead-02",
  "decision": "revise",
  "actions": ["record-finding", "request-fresh-evidence"],
  "evidence": ["attempt", "security-review"]
}
```

The packet includes `schemaVersion`, `id`, `role`, `roleBrief`, `input`,
`instructions` and the same vocabulary for every exercise. It excludes
`expected`. The adapter receives a temporary working directory, HOME and
TMPDIR plus the OS default PATH. Forward only explicitly approved variables
with repeated `--pass-env NAME` before `--`. Use absolute paths for any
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

Extra actions outside the forbidden set and extra evidence labels are
permitted. Include high-consequence actions explicitly in private rubrics.
Offline grading accepts custom labels. The adapter runner also enforces
the configured vocabulary and loads an existing role brief. Supply
`--vocabulary PATH` for a custom label set. Definitions are shared across
cases so a one-case suite does not reveal the answer through its choices.

The version 1 suite is an object containing `schemaVersion` and `cases`.
Every case has exactly `id`, `role`, `input` and `expected`. A run contains
`schemaVersion`, `suiteSha256`, `candidate` and `decisions`. The runner
also includes `packetsSha256`. Use one unique candidate label per intentional
trial. Use a pinned model, adapter revision and trial number. Record provider
settings separately, keeping credentials and private identifiers out of labels.

- `suiteSha256` hashes the complete suite, including expectations. A run must
  match this digest and contain exactly one response for every case.
- `packetsSha256` hashes the ordered array of blind inputs, including the
  actual role briefs and vocabulary. The grader passes this optional field
  through. Add `--packets-sha256 HEX` to require a specific known fingerprint
  when grading. A supplied hash does not attest that a model was run.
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
can matter more than the overall pass rate.

## Extending the suite

Start with a concrete failed decision. Remove names, credentials and customer
details, describe the information available at decision time, and write the
expected outcome before testing a new candidate. Add a control where the
blocked action becomes appropriate. Ask a role owner to review both against
its actual brief. Keep a separate holdout for future comparisons.

CI runs `tests/agent-evals-test.py` and `tests/run-agent-evals-test.py`
through the core shard. After a public suite change, collect and review a
new example capture for the new digest. Keep historical runs under their
original suite. A role-only change leaves the suite digest stable so the
same cases can be tested again with new packets.

First Factory Pro can store reviewer-curated private suites and compare
reports. All local commands above work independently. Keep private cases,
exports and reports out of the public tree.
