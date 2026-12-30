#!/usr/bin/env python3
"""Check every engine's table of reads without a compiler.

    python3 -B dev/declared_reads.py

Each read of the table needs a test in its own module or in the folder of that module, because the test that plays every
recording knows nothing about what this one read decides. A module called `reads` belongs to the one that it's in. And
nothing that a read has to say about itself may get a default. Then the compiler asks every new read for it: what is
masked, who may see it, how long it's valid, what it costs, which rights it needs and what happens without them.
"""
from pathlib import Path
import re
import sys

from boundary_rust import item_end, mask_tokens

ROOT = Path(__file__).resolve().parents[1]
ENGINES = Path("crates/engines")
# An engine has a table as soon as its reads declare themselves.
TABLES = "*/knowledge/src/reads/declaration.rs"
# `Dataset = form read => Fact(row)`, or the same without a form, a dataset or a fact.
ROW = re.compile(r"^\s*(?:\w+\s*=\s*(?:\w+ )?)?crate::([\w:]+)::(\w+)\s*(?:=>|;)", re.MULTILINE)
TEST = re.compile(r"#\[(?:tokio::)?test\b")
# What a read and its rows say about themselves on every engine. The types beside them are in the folder of each table.
SHARED = [Path("crates/culprit-protocol/src") / name for name in ("declared_reads.rs", "declared_reads/rows.rs")]
DEFAULTED = re.compile(r"\b(?:const|fn|type) (\w+)[^;{}]*?(?:\{| = )")


def code_of(path):
    return mask_tokens(path.read_text(encoding="utf-8"), literals=True)


def tables(root):
    """The folder of each engine's knowledge that has a table."""
    return [path.relative_to(root).parents[1] for path in sorted((root / ENGINES).glob(TABLES))]


def reads(root, knowledge):
    """The module of each read of the table, by the name of its type."""
    table = knowledge / "reads.rs"
    found = {row[2]: row[1] for row in ROW.finditer(code_of(root / table))}
    if not found:
        raise ValueError(f"{table}: found no read in the table")
    return found


def without_tests(root):
    problems = []
    for knowledge, (read, module) in ((folder, row) for folder in tables(root) for row in reads(root, folder).items()):
        module = knowledge / module.removesuffix("::reads").replace("::", "/")
        files = [root / f"{module}.rs", *(root / module).rglob("*.rs")]
        if not any(file.is_file() and TEST.search(code_of(file)) for file in files):
            problems.append(f"{read}: neither {module}.rs nor its folder has a test")
    return problems


def with_defaults(root):
    problems = []
    own = (path for folder in tables(root) for path in sorted((root / folder / "reads").glob("*.rs")))
    for path in (*(root / shared for shared in SHARED), *own):
        code = code_of(path)
        if (path.parent.name != "reads" or path.name == "declaration.rs") and re.search(r"\bDefault\b", code):
            problems.append(f"{path.relative_to(root)}: a type has a default")
        for trait in re.finditer(r"\bpub trait (\w+)", code):
            # `Stream<Row = Self::Row>` is a bound and no default.
            body = re.sub(r"<[^<>]*>", "", code[code.index("{", trait.end()):item_end(code, trait.start())])
            problems += [f"{path.name}: {trait[1]}::{member[1]} has a default" for member in DEFAULTED.finditer(body)]
    return problems


def main():
    if problems := without_tests(ROOT) + with_defaults(ROOT):
        sys.exit("\n".join(problems))
    print(f"{sum(len(reads(ROOT, table)) for table in tables(ROOT))} reads in the tables, each with tests of its own")


if __name__ == "__main__":
    main()
