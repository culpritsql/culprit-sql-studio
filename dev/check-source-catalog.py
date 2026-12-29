#!/usr/bin/env python3
"""Find sources that an engine declares and leaves off its list.

An engine lists its sources once, in its Knowledge crate. Core's catalog, `culprit sources` and the places in a saved scan
all come from that list, so a source that isn't on it would be missing from all three without a word. The compiler
already refuses a name that is listed twice and a name that no source has.
"""
import re
import sys
from pathlib import Path

import boundary_rust as rust

ROOT = Path(__file__).resolve().parent.parent
DECLARED = re.compile(r"\bconst\s+(\w+)\s*:\s*(?:\w+::)*Source\s*=")
LISTED = re.compile(r"\bconst\s+(?:ALL|SOURCES)\s*:\s*&\s*\[\s*(?:\w+::)*Source\s*\]\s*=")
DESCRIPTOR = re.compile(r"\bSource\s*\{\s*(?:name|reads|delivers)\s*[:,}]")


def problems(root):
    found = 0
    for engine in sorted((root / "crates/engines").iterdir()):
        declared, listed = [], set()
        for path in sorted(engine.glob("*/src/**/*.rs")):
            text = path.read_text(encoding="utf-8")
            if "test" in path.relative_to(engine).as_posix() or not re.search(r"\bSource\b", text):
                continue  # Each pattern above needs the name of this type.
            code = rust.mask_tokens(rust.production_source(text), literals=True)
            site = path.relative_to(root).as_posix()
            declared += [(source[1], f"{site}:{code.count(chr(10), 0, source.start()) + 1}")
                         for source in DECLARED.finditer(code)]
            for names in LISTED.finditer(code):
                listed.update(re.findall(r"\w+", code[names.end():rust.item_end(code, names.end())]))
            if site.startswith(f"crates/engines/{engine.name}/provider/") and DESCRIPTOR.search(code):
                yield f"{site}: a provider reads sources its engine declares. Move this one to the Knowledge crate."
        yield from (f"{site}: {name} isn't on the engine's list of sources" for name, site in declared
                    if name not in listed)
        found += len(declared)
    if not found:
        yield "No engine declares a source, so this check reads the wrong files."


if __name__ == "__main__":
    sys.exit("\n".join(problems(ROOT)) or None)
