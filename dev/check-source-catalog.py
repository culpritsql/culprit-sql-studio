#!/usr/bin/env python3
"""Find sources that an engine declares and leaves off its list.

An engine lists its sources once, in its Knowledge crate. Core's catalog, `culprit sources` and the places in a saved scan
all come from that list, so a source that isn't on it would be missing from all three without a word. A read whose rows a
check looks at brings its source to the list itself. The compiler refuses a name that is listed twice or that no source has.
"""
import re
import sys
from pathlib import Path

import boundary_rust as rust

ROOT = Path(__file__).resolve().parent.parent
DECLARED = re.compile(r"\bconst\s+(\w+)\s*:\s*(?:\w+::)*Source\s*=")
LIST = re.compile(r"\bconst\s+(\w+)\s*:\s*&\s*\[\s*(?:\w+::)*Source\s*\]\s*=")
CHECKED = re.compile(r"\bimpl\s+CheckedRow\s+for\s+(\w+)\s*\{[^}]*?\bconst\s+SOURCE\s*:[^=]*=\s*&\s*(\w+)")


def problems(root):
    found = 0
    for engine in sorted((root / "crates/engines").iterdir()):
        declared, lists = [], {}
        for path in sorted(engine.glob("*/src/**/*.rs")):
            text = path.read_text(encoding="utf-8")
            if "test" in path.relative_to(engine).as_posix() or not re.search(r"\bSource\b", text):
                continue  # Each pattern above needs the name of this type.
            code = rust.mask_tokens(rust.production_source(text), literals=True)
            site = path.relative_to(root).as_posix()
            brought = {source for row, source in CHECKED.findall(code) if re.search(rf"\bCheckedRows::of::<{row}>", code)}
            declared += [(source[1], f"{site}:{code.count(chr(10), 0, source.start()) + 1}")
                         for source in DECLARED.finditer(code) if source[1] not in brought]
            for names in LIST.finditer(code if "/knowledge/" in site else ""):
                lists.setdefault(names[1], []).extend(re.findall(r"\w+", code[names.end():rust.item_end(code, names.end())]))
        whole = [name for top in ("ALL", "SOURCES") for name in lists.get(top, ())]
        listed = {*whole, *(source for name in whole for source in lists.get(name, ()))}  # A list can be made from another.
        yield from (f"{site}: {name} isn't on the engine's list of sources" for name, site in declared
                    if name not in listed)
        found += len(declared)
    if not found:
        yield "No engine declares a source, so this check reads the wrong files."


if __name__ == "__main__":
    sys.exit("\n".join(problems(ROOT)) or None)
