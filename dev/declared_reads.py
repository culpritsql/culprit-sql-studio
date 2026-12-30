#!/usr/bin/env python3
"""Check SQL Server's table of reads without a compiler.

    python3 -B dev/declared_reads.py

Each read of the table needs a test in its own module or in the folder of that module, because the test that plays every
recording knows nothing about what this one read decides. A module called `reads` belongs to the one that it's in. And nothing that a read has to say about itself may get a
default. Then the compiler asks every new read for it: what is masked, who may see it, how long it's valid, what it costs,
which rights it needs and what happens without them.
"""
from pathlib import Path
import re
import sys

from boundary_rust import item_end, mask_tokens

ROOT = Path(__file__).resolve().parents[1]
KNOWLEDGE = Path("crates/engines/mssql/knowledge/src")
TABLE = KNOWLEDGE / "reads.rs"
# `Dataset = form read => Fact(row)`, or the same without a form or a dataset.
ROW = re.compile(r"^\s*(?:\w+\s*=\s*(?:\w+ )?)?crate::([\w:]+)::(\w+)\s*=>", re.MULTILINE)
TEST = re.compile(r"#\[(?:tokio::)?test\b")
# A read implements the traits in this folder, and declares itself with the types in this file.
DECLARATION = TABLE.with_suffix("") / "declaration.rs"
DEFAULTED = re.compile(r"\b(?:const|fn|type) (\w+)[^;{}]*?(?:\{| = )")


def code_of(path):
    return mask_tokens(path.read_text(encoding="utf-8"), literals=True)


def reads(root):
    """The module of each read of the table, by the name of its type."""
    found = {row[2]: row[1] for row in ROW.finditer(code_of(root / TABLE))}
    if not found:
        raise ValueError(f"{TABLE}: found no read in the table")
    return found


def without_tests(root):
    problems = []
    for read, module in reads(root).items():
        module = KNOWLEDGE / module.removesuffix("::reads").replace("::", "/")
        files = [root / f"{module}.rs", *(root / module).rglob("*.rs")]
        if not any(file.is_file() and TEST.search(code_of(file)) for file in files):
            problems.append(f"{read}: neither {module}.rs nor its folder has a test")
    return problems


def with_defaults(root):
    problems = [f"{DECLARATION}: a type has a default"] if re.search(r"\bDefault\b", code_of(root / DECLARATION)) else []
    for path in sorted((root / DECLARATION).parent.glob("*.rs")):
        code = code_of(path)
        for trait in re.finditer(r"\bpub trait (\w+)", code):
            # `Stream<Row = Self::Row>` is a bound and no default.
            body = re.sub(r"<[^<>]*>", "", code[code.index("{", trait.end()):item_end(code, trait.start())])
            problems += [f"{path.name}: {trait[1]}::{member[1]} has a default" for member in DEFAULTED.finditer(body)]
    return problems


def main():
    if problems := without_tests(ROOT) + with_defaults(ROOT):
        sys.exit("\n".join(problems))
    print(f"{len(reads(ROOT))} reads in the table, each with tests of its own")


if __name__ == "__main__":
    main()
