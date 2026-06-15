#!/usr/bin/env python3
"""find-unpaired-calls.py -- find PATTERN_A calls not paired with PATTERN_B
in the same function body. Uses brace counting for function boundaries.

Usage:
  ./find-unpaired-calls.py nft_is_active( nft_is_active_next( net/netfilter/
  ./find-unpaired-calls.py fdget( fdput( io_uring/
"""

import os
import re
import sys

# Matches common C function declarations
FUNC_RE = re.compile(
    r'^\s*'                          # leading whitespace
    r'(static\s+|inline\s+|extern\s+)*'  # qualifiers
    r'(\w[\w\s\*]+\s+|\*+\s+)?'     # return type (optional for K&R)
    r'(\w+)\s*\('                    # function name + (
)


def find_unpaired(src_dir, pat_a, pat_b):
    results = []
    for root, _, files in os.walk(src_dir):
        for fname in files:
            if not fname.endswith('.c'):
                continue
            fpath = os.path.join(root, fname)
            try:
                with open(fpath) as f:
                    lines = f.readlines()
            except (OSError, UnicodeDecodeError):
                continue

            brace = 0
            func_name = None
            func_start = 0
            has_a = False
            has_b = False
            entered_function = False

            for i, raw in enumerate(lines):
                stripped = raw.strip()

                # Skip non-code lines at top level
                if brace == 0 and func_name is None:
                    if not stripped or stripped.startswith('#') or \
                       stripped.startswith('/*') or stripped.startswith('*') or \
                       stripped.startswith('//'):
                        continue

                # Detect function name when brace starts from 0
                if brace == 0 and func_name is None:
                    m = FUNC_RE.search(raw)
                    if m:
                        func_name = m.group(3)
                        func_start = i + 1

                n_open = stripped.count('{')
                n_close = stripped.count('}')

                if func_name is not None:
                    if pat_a in raw:
                        has_a = True
                    if pat_b in raw:
                        has_b = True

                brace += n_open - n_close

                if brace > 0 and func_name is not None:
                    entered_function = True

                if brace <= 0 and func_name is not None and entered_function:
                    if has_a and not has_b:
                        results.append((fpath, func_start, func_name))
                    has_a = False
                    has_b = False
                    func_name = None
                    entered_function = False
                    brace = 0

    return results


if __name__ == '__main__':
    if len(sys.argv) < 4:
        print(f"Usage: {sys.argv[0]} <pattern_a> <pattern_b> <path>")
        sys.exit(1)

    src_dir = sys.argv[3]
    if not os.path.isdir(src_dir):
        print(f"Error: {src_dir} is not a directory")
        sys.exit(1)

    for fpath, line, func in find_unpaired(src_dir, sys.argv[1], sys.argv[2]):
        print(f"{fpath}:{line}: {func}")
