#!/usr/bin/env bash
# Static Proof Reach & Hygiene Auditor for rattle-noise.
# Scans all .rt, .antt, antt-project.json, and BUILD.bazel files under
# core/, crypto/, and antt-proofs/ and fails (exit 1) on any escape hatches:
#   extern "C", proved = False, unproved, unsafe, sorry, admit, postulate, axiom, holes (?name)
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

exec python3 - "$REPO_ROOT" "$@" <<'PY'
import json
import os
import re
import sys
from pathlib import Path

repo_root = Path(sys.argv[1])
target_dirs = ["crypto", "core", "antt-proofs"]
if "--include-smoke" in sys.argv[2:]:
    target_dirs.append("toolchain/smoke")
    target_dirs.append("toolchain/smoke-antt")

def strip_rt_comments(text: str) -> list[tuple[int, str]]:
    """Strip // and /* ... */ comments while preserving line numbers."""
    out = []
    in_block = False
    for lineno, line in enumerate(text.splitlines(), 1):
        res = []
        i = 0
        n = len(line)
        while i < n:
            if in_block:
                end = line.find("*/", i)
                if end == -1:
                    break
                in_block = False
                i = end + 2
            elif line[i:i+2] == "//":
                break
            elif line[i:i+2] == "/*":
                in_block = True
                i += 2
            else:
                res.append(line[i])
                i += 1
        out.append((lineno, "".join(res)))
    return out

def strip_antt_comments(text: str) -> list[tuple[int, str]]:
    """Strip -- and {- ... -} comments while preserving line numbers."""
    out = []
    depth = 0
    for lineno, line in enumerate(text.splitlines(), 1):
        res = []
        i = 0
        n = len(line)
        while i < n:
            if depth > 0:
                if line[i:i+2] == "{-":
                    depth += 1
                    i += 2
                elif line[i:i+2] == "-}":
                    depth -= 1
                    i += 2
                else:
                    i += 1
            elif line[i:i+2] == "--":
                break
            elif line[i:i+2] == "{-":
                depth += 1
                i += 2
            else:
                res.append(line[i])
                i += 1
        out.append((lineno, "".join(res)))
    return out

def strip_bazel_comments(text: str) -> list[tuple[int, str]]:
    out = []
    for lineno, line in enumerate(text.splitlines(), 1):
        # Strip # comments outside strings
        in_str = None
        res = []
        i = 0
        while i < len(line):
            ch = line[i]
            if in_str:
                res.append(ch)
                if ch == "\\" and i + 1 < len(line):
                    res.append(line[i+1])
                    i += 2
                    continue
                if ch == in_str:
                    in_str = None
            else:
                if ch in ('"', "'"):
                    in_str = ch
                    res.append(ch)
                elif ch == "#":
                    break
                else:
                    res.append(ch)
            i += 1
        out.append((lineno, "".join(res)))
    return out

RT_RULES = [
    ("extern \"C\"", re.compile(r'\bextern\s+"C"')),
    ("unsafe", re.compile(r'\bunsafe\b')),
    ("proved = False", re.compile(r'\bproved\s*=\s*False\b')),
]

ANTT_RULES = [
    ("sorry", re.compile(r'\bsorry\b')),
    ("admit", re.compile(r'\badmit\b')),
    ("postulate", re.compile(r'\bpostulate\b')),
    ("axiom", re.compile(r'^\s*(?:pub\s+)?axiom\b')),
    ("hole (?)", re.compile(r'(?:^|\s)\?[A-Za-z0-9_-]*(?:\s|$)')),
]

BAZEL_RULES = [
    ("proved = False", re.compile(r'\bproved\s*=\s*False\b')),
    ("unproved", re.compile(r'\bunproved\s*=\s*\[')),
    ("axioms", re.compile(r'\baxioms\s*=\s*\[')),
]

counts = {}
violations = []

for rel_dir in target_dirs:
    root = repo_root / rel_dir
    dir_counts = {"rt": 0, "antt": 0, "bazel": 0, "project": 0, "exists": root.exists()}
    counts[rel_dir] = dir_counts
    if not root.exists():
        continue

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if not d.startswith(".") and d != "target")
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            rel_path = fpath.relative_to(repo_root)

            if fname.endswith(".rt"):
                dir_counts["rt"] += 1
                text = fpath.read_text(encoding="utf-8")
                for lineno, code in strip_rt_comments(text):
                    for label, pat in RT_RULES:
                        if pat.search(code):
                            violations.append((str(rel_path), lineno, label, code.strip()))

            elif fname.endswith(".antt"):
                dir_counts["antt"] += 1
                text = fpath.read_text(encoding="utf-8")
                for lineno, code in strip_antt_comments(text):
                    for label, pat in ANTT_RULES:
                        if pat.search(code):
                            violations.append((str(rel_path), lineno, label, code.strip()))

            elif fname == "BUILD.bazel":
                dir_counts["bazel"] += 1
                text = fpath.read_text(encoding="utf-8")
                for lineno, code in strip_bazel_comments(text):
                    for label, pat in BAZEL_RULES:
                        if pat.search(code):
                            violations.append((str(rel_path), lineno, label, code.strip()))

            elif fname == "antt-project.json":
                dir_counts["project"] += 1
                data = json.loads(fpath.read_text(encoding="utf-8"))
                if data.get("axioms"):
                    violations.append((str(rel_path), 1, "axioms in antt-project.json", str(data["axioms"])))

print("=== rattle-noise Proof Reach & Hygiene Audit ===")
total_rt = total_antt = total_bazel = 0
for rel_dir, c in counts.items():
    status = "scanned" if c["exists"] else "not yet present"
    total_rt += c["rt"]
    total_antt += c["antt"]
    total_bazel += c["bazel"]
    print(f"  {rel_dir:<22} [{status:15}]  .rt={c['rt']:<3}  .antt={c['antt']:<3}  BUILD.bazel={c['bazel']:<3}")

print(f"Totals: {total_rt} .rt, {total_antt} .antt, {total_bazel} BUILD.bazel files scanned.")
print("Forbidden patterns checked: extern \"C\", unsafe, proved = False, unproved, axioms/axiom, sorry, admit, postulate, AnTT holes (?)")

if violations:
    print(f"\nFAIL: {len(violations)} proof-hygiene violation(s) found:")
    for path, lineno, label, snippet in violations:
        print(f"  {path}:{lineno}: [{label}] {snippet}")
    sys.exit(1)

print("PASS: 0 escape hatches, 0 axioms, 0 holes, 0 unsafe/FFI blocks found.")
PY
