"""Locate the KAVACH backend so the evaluation scripts can import the deployed code."""
import sys
from pathlib import Path

_here = Path(__file__).resolve().parent
for _cand in (_here.parent / "backend", _here.parent / "work" / "kavach-app" / "backend", Path.cwd() / "backend"):
    if (_cand / "app" / "policy" / "kap.py").exists():
        sys.path.insert(0, str(_cand))
        break
else:
    raise SystemExit("KAVACH backend not found: place evaluation/ next to backend/")
