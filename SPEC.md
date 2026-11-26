# SPEC: detection-as-code

Problem: detection rules are usually clicked into a console with no tests, so nobody can say whether a rule still fires or whether an edit weakened it.

Audience: a security or platform engineer reviewing whether rules can be treated as code.

## Requirements (each is pass or fail)

- R1 The YAML subset parser reads block mappings, block lists, inline lists, quoted and plain scalars, comments.
- R2 The parser raises on duplicate keys, tabs, stray indentation, empty input, flow mappings, anchors, block scalars, nested inline lists, unterminated quotes.
- R3 `dumps` round-trips what `loads` reads and refuses what it cannot write.
- R4 Event rules fire per matching event; missing fields never match; `gte` ignores booleans and strings.
- R5 Threshold rules fire at count within window (inclusive), not below count, not outside the window; groups are independent; input order does not matter.
- R6 Travel rules fire on a country change within the window for one user, not on same country, late change, or different users.
- R7 JSONL reading rejects invalid JSON, non-objects, non-UTF-8; windowed rules reject missing or non-string or malformed timestamps.
- R8 Between 6 and 8 rules exist, covering impossible travel, brute force, admin grant, mass download, LLM tool exfiltration, disabled logging, with the ATT&CK ids in the README table.
- R9 Lint rejects: missing required field, bad severity, bad ATT&CK id, bad rule id, unknown type or operator, empty filters, malformed filter, bad threshold or travel parameters, duplicate ids, unparseable file, missing or empty fixture.
- R10 Every rule fires on its positive fixture and is silent on its negative fixture.
- R11 Mutation check: control passes; every rule has a valid weakened copy that turns the suite red; a non-discriminating fixture shows up as a survivor; a red control kills nothing.
- R12 `verify.py` prints `VERIFY N/N` as its last line and exits 1 on any miss, on zero rules, and on missing directories.
- R13 README line 1 starts `Proves: `, the word synthetic appears once, Results equals the verify output, every rule is in the table with severity and ATT&CK id.
- R14 Hostile inputs: empty event lists, empty rules directory, repeated and out-of-order events.

## Out of scope

Real log ingestion, a query language, Sigma compatibility, alert routing, tuning on live traffic, geo-IP.

## Threat table (what the repo guards against)

| Failure | Guard |
|---------|-------|
| Rule edit weakens detection silently | mutation check (R11) |
| Empty fixture makes a rule look clean | lint requires non-empty fixtures (R9), zero rules is a failure (R12) |
| Malformed rule is skipped quietly | load errors surface as lint failures (R9) |
| README numbers drift from reality | drift test (R13) |

## Steelman and pre-mortem

- Strongest case this proves nothing: the fixtures are written by the same author as the rules, so a rule that fits its own fixtures says little about real traffic.
- A screener will say thresholds are arbitrary and one weakening per rule is a thin mutation set. Both are true; the README says thresholds are fixture-tuned.
- Likely failure in front of a reviewer: someone asks for Sigma compatibility or live data. Answer: out of scope, listed.
