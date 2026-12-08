"""Make `python -m pytest` work from a bare clone (no install needed).

Three things a bare clone needs:
1. pytest itself must import the package -> put src/ on sys.path here.
2. tests that spawn `python -m <pkg>` subprocesses need a child PYTHONPATH
   -> export it so the spawned interpreter can import from src/ as well.
3. both sides of any subprocess pipe must speak the same encoding -> pin
   PYTHONIOENCODING=utf-8 so report text (box drawing, CJK evidence) cannot
   desync from the test reader on any platform/locale combination.
All are no-ops when the project is pip-installed.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"

if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

_parts = [p for p in os.environ.get("PYTHONPATH", "").split(os.pathsep) if p]
if str(SRC) not in _parts:
    _parts.insert(0, str(SRC))
os.environ["PYTHONPATH"] = os.pathsep.join(_parts)
os.environ.setdefault("PYTHONIOENCODING", "utf-8")
