Proves: six detection rules kept as YAML code fire on their attack logs, stay silent on their near-miss logs, and a weakened copy of every rule turns the suite red.

# detection-as-code

Detection rules live in `rules/` as plain YAML. Each rule has its own positive and negative log fixture in `fixtures/` (JSONL). A stdlib-only Python engine evaluates them, a lint checks the rule files, and a mutation check proves the tests would notice a weakened rule. The data is synthetic, standard library only, offline, and runs in a few seconds.

## Quickstart

```
/usr/bin/python3 -I verify.py
```

Needs Python 3.9 or newer and nothing else. The YAML files are read by a small parser in `dac/yaml_mini.py` that supports only the subset the rules use and rejects everything else. Exit code is 0 only when the final line shows every check passed, 1 otherwise. Scratch copies for the mutation check go under `.tmp/` (gitignored).

## Rules

| Id | Rule | Severity | ATT&CK | Logic |
|----|------|----------|--------|-------|
| DAC-001 | Impossible travel between successful logins | high | T1078 | same user, successful logins from two countries within 3600 s |
| DAC-002 | Brute-force burst of failed logins from one source | high | T1110 | 5 failed logins from one source IP within 60 s |
| DAC-003 | Privileged role granted to an account | critical | T1098 | `role_grant` event with role admin, owner or global_admin |
| DAC-004 | Mass download by one user in a short window | medium | T1530 | 20 downloads by one user within 300 s |
| DAC-005 | LLM agent sends data out through an outbound tool to an untrusted destination | high | T1567 | `tool_call` of http_post, send_email or upload_file with `dest_trusted` false |
| DAC-006 | Audit logging stopped or deleted | critical | T1562.008 | StopLogging, DeleteTrail or DisableAuditLog that succeeded |

Rule file shape: `id`, `title`, `severity` (low, medium, high, critical), `attack`, and a `detection` block of type `event`, `threshold` or `travel` with a list of filters (`eq`, `ne`, `in`, `not_in`, `contains`, `startswith`, `gte`). Lint requires all of those, unique ids, valid operators and parameters, and non-empty fixtures for every rule.

## Planted cases

| Rule | Fires on (positive) | Silent on (negative) |
|------|---------------------|----------------------|
| DAC-001 | US then RO login 20 min apart | same country twice; next-day change; second login failed; two different users |
| DAC-002 | 6 failures in 40 s from one IP | 4 failures in 30 s; 5 failures spread over 8 min; successful logins |
| DAC-003 | `admin` grant | `viewer` and `editor` grants; a `role_revoke` of admin |
| DAC-004 | 25 downloads in under 4 min | 19 downloads in under 4 min; 25 downloads over about 2.5 h |
| DAC-005 | `http_post` to an untrusted host | `http_post` to a trusted host; `read_file`; trusted `send_email`; a model call |
| DAC-006 | `StopLogging` that succeeded | `StartLogging`; a denied `StopLogging`; an unrelated write |

Mutation check: for each rule a weakened copy is written into `.tmp/` (threshold rules get a count raised by 1000, other rules lose their last filter). A copy only counts as killed when it is still a valid rule and the fixtures no longer pass. A control copy with nothing changed must pass first. A test plants a fixture that cannot tell the weakened rule apart and asserts the survivor is reported.

## Limitations

- Missing fields never match a filter, including `ne` and `not_in`. An event without the grouping field is ignored by threshold and travel rules.
- Travel compares consecutive successful logins per user by country label. It has no geo-distance or VPN logic.
- Threshold rules fire once per group, not once per window. Timestamps must be UTC `YYYY-MM-DDTHH:MM:SSZ`; anything else is an error, not a skip.
- DAC-006 ignores denied attempts to stop logging. DAC-005 trusts the `dest_trusted` field the log source supplies.
- Thresholds are fixture-tuned, not tuned on production traffic. Nothing here is a claim about real-world false-positive rates.
- The rules are a starting point and a pattern. They do not replace a detection platform.

## Results

```
lint 6/6
positive 6/6
negative 6/6
control 1/1
mutants killed 6/6
```

`/usr/bin/python3 -I verify.py` prints these lines, then the unit-test count and a final `VERIFY N/N` line. A test fails when this block drifts from the real output.
