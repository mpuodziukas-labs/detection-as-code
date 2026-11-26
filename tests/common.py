import os
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

TMP = ROOT / ".tmp"


def fresh_dir(name):
    """Empty scratch dir under the repo's .tmp/ (gitignored)."""
    d = TMP / name
    if d.exists():
        shutil.rmtree(d)
    d.mkdir(parents=True)
    return d


def copy_tree(name):
    """Copy rules/ and fixtures/ into a scratch root; return the scratch root."""
    d = fresh_dir(name)
    shutil.copytree(ROOT / "rules", d / "rules")
    shutil.copytree(ROOT / "fixtures", d / "fixtures")
    return d


def ev(ts, **kw):
    e = {"ts": ts}
    e.update(kw)
    return e
