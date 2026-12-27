#!/usr/bin/env python3
"""Verify the JNI surface matches the Kotlin declarations.

A renamed or missing `#[no_mangle]` export becomes an `UnsatisfiedLinkError` at
runtime, which the host catches broadly (the UI then quietly reports "no .so"),
so nothing fails until a user hits that code path. This script fails the build
instead:

  * every `external fun` in FerrisNative.kt must have a matching Rust export,
  * every Rust export must be declared on the Kotlin side (no dead symbols),
  * argument counts must agree,
  * the Rust core must contain no `unsafe` blocks.

Usage: python3 tools/check-jni.py
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
KT = ROOT / "android/app/src/main/java/com/ferris/browser/rust/FerrisNative.kt"
RS = ROOT / "rust/src"

PREFIX = "Java_com_ferris_browser_rust_FerrisNative_"


def kotlin_declarations() -> dict[str, int]:
    """name -> number of Kotlin parameters."""
    source = KT.read_text(encoding="utf-8")
    found: dict[str, int] = {}
    for match in re.finditer(r"external\s+fun\s+(\w+)\s*\(", source):
        name = match.group(1)
        i = match.end()  # just after '('
        depth, args, current = 1, [], ""
        while i < len(source) and depth:
            ch = source[i]
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    break
            if ch == "," and depth == 1:
                args.append(current)
                current = ""
            else:
                current += ch
            i += 1
        if current.strip():
            args.append(current)
        found[name] = len([a for a in args if a.strip()])
    return found


def rust_exports() -> dict[str, int]:
    """symbol -> number of JNI parameters after (env, class)."""
    found: dict[str, int] = {}
    for path in sorted(RS.glob("*.rs")):
        text = path.read_text(encoding="utf-8")
        for match in re.finditer(re.escape(PREFIX) + r"(\w+)\s*\(", text):
            name = match.group(1)
            i = match.end()
            depth, params, current = 1, [], ""
            while i < len(text) and depth:
                ch = text[i]
                if ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                    if depth == 0:
                        break
                if ch == "," and depth == 1:
                    params.append(current)
                    current = ""
                else:
                    current += ch
                i += 1
            if current.strip():
                params.append(current)
            found[name] = max(len([p for p in params if p.strip()]) - 2, 0)
    return found


def unsafe_blocks() -> list[str]:
    hits = []
    for path in sorted(RS.rglob("*.rs")):
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            stripped = line.strip()
            if stripped.startswith("//") or stripped.startswith("///"):
                continue
            if re.search(r"\bunsafe\s*\{", stripped) or re.search(r"\bunsafe\s+fn\b", stripped):
                hits.append(f"{path.relative_to(ROOT)}:{lineno}: {stripped}")
    return hits


def main() -> int:
    errors: list[str] = []
    kt = kotlin_declarations()
    rs = rust_exports()

    for name, argc in sorted(kt.items()):
        if name not in rs:
            errors.append(f"Kotlin declares {name}() but Rust exports no symbol for it")
        elif rs[name] != argc:
            errors.append(
                f"{name}: Kotlin passes {argc} arg(s), Rust takes {rs[name]} (JNI adds env + class)"
            )
    for name in sorted(set(rs) - set(kt)):
        errors.append(f"Rust exports {name} but FerrisNative.kt does not declare it")

    errors.extend(f"unsafe code found: {h}" for h in unsafe_blocks())

    if errors:
        print("JNI surface check FAILED:")
        for e in errors:
            print("  -", e)
        return 1

    print(f"JNI surface OK: {len(kt)} symbols, argument counts match, no unsafe blocks.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
