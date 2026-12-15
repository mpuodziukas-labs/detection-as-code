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
- R10 Every rule fires on its positive fixture and is silent on its negative fixture. For event rules every line of the positive fixture must fire.
- R11 Mutation check: control passes; every rule has a valid weakened copy that turns the suite red; a non-discriminating fixture shows up as a survivor; a red control kills nothing.
- R12 `verify.py` prints `VERIFY N/N` as its last line and exits 1 on any miss, on zero rules, and on missing directories.
- R13 README line 1 is the title, line 3 starts `Proves: `, the word synthetic appears once, Results equals the verify output, every rule is in the table with severity and ATT&CK id.
- R14 Hostile inputs: empty event lists, empty rules directory, repeated and out-of-order events.

## Out of scope

Real log ingestion, a query language, Sigma compatibility, alert routing, tuning on live traffic, geo-IP.

## Threat table (what the repo guards against)

| Failure | Guard |
|---------|-------|
| Rule edit weakens detection silently | mutation check (R11), `make mutants` and `/usr/bin/python3 -I verify.py` |
| Empty fixture makes a rule look clean | lint requires non-empty fixtures (R9), zero rules is a failure (R12), `make test` |
| Malformed rule is skipped quietly | load errors surface as lint failures (R9), `make test` |
| README numbers drift from reality | drift test (R13), `make regen` rewrites the block and `make test` checks it |

- R15 Hostile input: tabs, anchors, flow maps, nested one-line lists, duplicate keys, empty or comment-only files, a BOM, bad escapes, invalid JSONL, non-canonical timestamps and structured group values all raise; Unicode line separators inside JSON or quoted YAML text do not split a line; a null group value is missing; a boolean never equals 0 or 1; unknown rule keys and stray files in `rules/` fail lint.
- R16 Mutation set: 49 mutants over the six rules (count +1000, +1, -1; window -1 s, +1 s and times 1000; drop first or last condition; invert each comparison; drop each value of an `in` list; group by `action`), all killed, and each family has a test that plants a loose fixture and sees the survivor.

## Steelman and pre-mortem

Steelman, what a skeptical detection engineer would say this does not prove. The rules and the logs were written by the same person on the same afternoon, so a pass shows the harness is wired correctly and that the rules agree with the author's own idea of an attack, not that they catch anything real. Nothing here measures recall or false positives on real traffic, the thresholds (5 in 60 s, 20 in 300 s, 3600 s) are chosen to fit the fixtures, and impossible travel by country label ignores VPNs, mobile carriers and shared accounts. Mutation testing proves the fixtures notice 49 specific edits; it does not prove the fixtures notice edits nobody thought to mutate. The YAML reader is a subset, so a rule that is valid Sigma may be rejected, and the engine keeps whole files in memory, so it says nothing about volume.

Pre-mortem, three ways this fails in real use.
1. Fixture drift. Someone loosens a positive fixture (more events than the threshold, a shorter span than the window) and an off-by-one in a rule stops being caught. The original fixtures had exactly this gap: six failures in 40 s let `count+1` and a one-second window cut survive. Mitigation: positives now sit exactly on the boundary and tests replant the loose version to confirm the survivor shows up.
2. Log shape mismatch. Real sources name fields differently, send local time or epoch seconds, or put nulls where a field is absent. A rule that never sees its field never fires, and the pass on synthetic logs gives no warning. Mitigation in the engine: timestamps outside `YYYY-MM-DDTHH:MM:SSZ` raise instead of being skipped, nulls count as missing, lists in a group field raise. The gap that remains is field naming, which only a test on real exports would reveal.
3. Silent rule loss. A rule file with a typo in its name, a new extension, or a stray key is dropped by a loader that looks fine. Mitigation: only `.yml` and `.yaml` load, any other file in `rules/` is a lint failure, unknown keys fail lint, and zero rules checked is a failure. The remaining risk is a rule that lints clean but whose logic is wrong.
