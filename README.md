# detection-as-code

Shows: six detection rules kept as YAML code fire on their attack logs and stay silent on their near-miss logs. A weakened copy of every rule turns the suite red.

<!-- if-then:begin sha=db616b18 -->
Fails verification when a rule edit weakens a detection so its attack log no longer fires.

| if | then | expect |
|---|---|---|
| you want to see a planted weakening (DAC-002 count raised from 5 to 500) fail verification | run `bash scripts/planted-demo.sh` | exit 1, last lines below |

```text
  MISS survivor DAC-003
  MISS survivor DAC-004
  MISS survivor DAC-005
  MISS survivor DAC-006
VERIFY 17/68 (units skipped)
```

| caught | limit |
|---|---|
| positive 5/6; MISS positive DAC-002: 0 alerts; control 0/1; mutants killed 0/49; VERIFY below total (units skipped) | Missing fields never match a filter, and the travel rule compares country labels with no geo-distance or VPN logic. |

Exit 1 here is the gate holding this repo's own planted cases. It does not grade any other result.
<!-- if-then:end -->

Detection rules live in `rules/` as plain YAML. Each rule has its own positive and negative log fixture in `fixtures/` (JSONL). A stdlib-only Python engine evaluates them, a lint checks the rule files, and a mutation check shows the tests would notice a weakened rule. It uses the standard library only, runs offline, and finishes in a few seconds.

## Quickstart

```
/usr/bin/python3 -I verify.py
```

Needs Python 3.9 or newer and nothing else. The YAML files are read by a small parser in `dac/yaml_mini.py` that supports only the subset the rules use and rejects everything else. Exit code is 0 only when the final line shows every check passed, 1 otherwise. Scratch copies for the mutation check go under `.tmp/` (gitignored).

## Selftest

`make selftest` runs the planted-bug check: each planted bug must make the tests fail.

## Rules

| Id | Rule | Severity | ATT&CK | Logic |
|----|------|----------|--------|-------|
| DAC-001 | Impossible travel between successful logins | high | T1078 | same user, successful logins from two countries within 3600 s |
| DAC-002 | Brute-force burst of failed logins from one source | high | T1110 | 5 failed logins from one source IP within 60 s |
| DAC-003 | Privileged role granted to an account | critical | T1098 | `role_grant` event with role admin, owner or global_admin |
| DAC-004 | Mass download by one user in a short window | medium | T1530 | 20 downloads by one user within 300 s |
| DAC-005 | LLM agent sends data out through an outbound tool to an untrusted destination | high | T1567 | `tool_call` of http_post, send_email or upload_file with `dest_trusted` false |
| DAC-006 | Audit logging stopped or deleted | critical | T1562.008 | StopLogging, DeleteTrail or DisableAuditLog that succeeded |

Rule file shape: `id`, `title`, `severity` (low, medium, high, critical), `attack`, and a `detection` block of type `event`, `threshold` or `travel`. The block has a list of filters (`eq`, `ne`, `in`, `not_in`, `contains`, `startswith`, `gte`). Lint requires all of those, unique ids, valid operators and parameters, and non-empty fixtures for every rule.

## Planted cases

| Rule | Fires on (positive) | Silent on (negative) |
|------|---------------------|----------------------|
| DAC-001 | US then RO login exactly 60 min apart | same country twice; next-day change; second login failed; two different users; a change 3601 s later |
| DAC-002 | 5 failures in exactly 60 s from one IP | 4 failures in 30 s; 5 failures spread over 8 min; 5 failed MFA challenges in 20 s; successful logins; 5 failures in 61 s; 5 failures in 60 s from 5 different IPs |
| DAC-003 | `admin`, `owner` and `global_admin` grants | `viewer` and `editor` grants; a `role_revoke` of admin |
| DAC-004 | 20 downloads in exactly 300 s | 19 downloads in under 4 min; 25 downloads over about 2.5 h; 20 downloads in 301 s; two users with 10 downloads each |
| DAC-005 | `http_post`, `send_email` and `upload_file` to an untrusted host | `http_post` to a trusted host; `read_file`; trusted `send_email`; a model call |
| DAC-006 | `StopLogging`, `DeleteTrail` and `DisableAuditLog` that succeeded | `StartLogging`; a denied `StopLogging`; an unrelated write |

Mutation check: each rule gets every weakened copy that applies, written into `.tmp/`: threshold count raised by 1000, by 1, or lowered by 1. Window shortened or widened by 1 s, or stretched a thousandfold. First or last condition dropped. Each comparison inverted in turn (`eq` to `ne`, `in` to `not_in`). Each value dropped from an `in` list in turn. The group field swapped for `action`. That is 49 mutants over six rules. A copy only counts as killed when it is still a valid rule and the fixtures no longer pass. A control copy with nothing changed must pass first. Tests plant a loose fixture for several mutators and assert the survivor is reported. For event rules every line of the positive fixture must fire, so each `in` value needs its own line.

## Honesty Statement

- Every log line here is synthetic, written by hand for these tests. Nothing was collected from a real system.
- This is not a production SIEM. It has no ingestion, storage, alert routing or case handling.
- Measured: each rule fires on its positive log and stays silent on its negative log. The rule files lint, and 49 deliberately weakened copies are all caught by those logs.
- Not measured: detection rate or false-positive rate on real traffic, or performance at volume. Evasion by an adversary who knows the rules is not measured. Coverage of the ATT&CK techniques named in the table is not measured beyond the one behaviour each rule encodes.
- The same author wrote the rules and the logs, so agreement between them shows the checks are wired correctly, not that the rules are good.

## Limitations

- Missing fields never match a filter, including `ne` and `not_in`. An event without the grouping field is ignored by threshold and travel rules.
- Travel compares consecutive successful logins per user by country label. It has no geo-distance or VPN logic.
- Threshold rules fire once per group, not once per window. Threshold and travel rules need timestamps in UTC `YYYY-MM-DDTHH:MM:SSZ`; anything else is an error, not a skip. Event rules do not read the timestamp.
- DAC-006 ignores denied attempts to stop logging. DAC-005 trusts the `dest_trusted` field the log source supplies.
- A null grouping value counts as missing; a list or object there is an error. A JSON boolean never equals 0 or 1.
- Rule files must end in `.yml` or `.yaml`; any other file in `rules/` is a lint failure, and unknown keys are rejected.
- Thresholds are fixture-tuned, not tuned on production traffic. Nothing here is a claim about real-world false-positive rates.
- The rules are a starting point and a pattern. They do not replace a detection platform.

## Results

```
lint 6/6
positive 6/6
negative 6/6
control 1/1
mutants killed 49/49
```

`/usr/bin/python3 -I verify.py` prints these lines, then the unit-test count and a final `VERIFY N/N` line. A test fails when this block drifts from the real output.
