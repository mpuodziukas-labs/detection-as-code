#!/usr/bin/env python3
# prevents: the README Results block drifting from what verify.py prints
"""Rewrite the README Results block from the real check output. Running it twice changes nothing."""
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import verify  # noqa: E402

readme = HERE / "README.md"
text = readme.read_text()
block = "\n".join(verify.group_lines(HERE))
new, n = re.subn(r"(## Results\n+```\n).*?(\n```)", lambda m: m.group(1) + block + m.group(2), text, count=1, flags=re.S)
if n != 1:
    sys.exit("README has no Results block")
readme.write_text(new)
print(block)
