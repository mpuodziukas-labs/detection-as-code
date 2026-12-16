#!/bin/bash
# Planted-failure demo for the README first screen: runs on a scratch copy or a temp file,
# never edits the tree. Expected exit code: 1.
s=$(mktemp -d "${TMPDIR:-/tmp}/it.XXXXXX") && cp -R . "$s/w" && cd "$s/w" && sed 's/count: 5$/count: 500/' rules/dac-002-brute-force-burst.yml > "$s/r.yml" && cp "$s/r.yml" rules/dac-002-brute-force-burst.yml && /usr/bin/python3 -I verify.py --no-unit
