"""Reproduce the RDS002 near-miss measurements quoted in docs/rules.md.

Run:  python docs/bench_near_miss.py

The point is not the absolute timing (CPython version and CPU matter) but the
shape of the curve: `(a|aa)+` grows exponentially while patterns that merely
share a first character stay flat.
"""

from __future__ import annotations

import re
import time

CASES = [
    # (label, pattern, input builder)
    ("catastrophic (a|aa)", r"^(?:a|aa)+$", lambda n: "a" * n + "X"),
    ("catastrophic (a|aa|aaa)", r"^(?:a|aa|aaa)+$", lambda n: "a" * n + "X"),
    ("near-miss (abc|abd)", r"^(?:abc|abd)+$", lambda n: "abc" * n + "X"),
    ("near-miss (foo|foobar)", r"^(?:foo|foobar)+$", lambda n: "foo" * n + "X"),
    ("near-miss (ab|abc)", r"^(?:ab|abc)+$", lambda n: "ab" * n + "X"),
    ("near-miss (ab\\b|abc\\b)", r"^(?:ab\b|abc\b)+$", lambda n: "ab" * n + "X"),
]
SIZES = (10, 16, 22, 26)


def main() -> None:
    for label, pattern, make_input in CASES:
        compiled = re.compile(pattern)
        cells = []
        for n in SIZES:
            text = make_input(n)
            started = time.perf_counter()
            compiled.match(text)
            elapsed_ms = (time.perf_counter() - started) * 1000
            cells.append(f"n={n}:{elapsed_ms:.3f}ms")
        print(f"{label:26} " + "  ".join(cells))


if __name__ == "__main__":
    main()
