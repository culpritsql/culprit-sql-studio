#!/usr/bin/env python3
"""Check every engine's table of reads without a compiler.

    python3 -B dev/declared_reads.py

Each read that declares itself needs a row in the table, or no host would ever open it. And nothing that a read has to say
about itself may get a default. Then the compiler asks every new read for it: what is masked, who may see it, how long it's
valid, what it costs, which rights it needs and what happens without them. It also asks for `saves`, a part of what only this
read makes of its recording. The Provider Roster plays every read of a table by its ID and looks for that part.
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
ROW = re.compile(r"^\s*(?:\w+\s*=\s*(?:\w+ )?)?crate::[\w:]+::(\w+)\s*(?:=>|;)", re.MULTILINE)
# A trait with the recipe of a read. Each engine has its own, and a second one if a scan alone has some reads.
RECIPE = re.compile(r"\bpub trait (\w+)[^{]*\{[^}]*\bconst RECIPE\b")
# What a read and its rows say about themselves on every engine. The types beside them are in the folder of each table.
SHARED = [
    *(Path("crates/culprit-protocol/src") / name for name in ("declared_reads.rs", "declared_reads/rows.rs")),
    Path("crates/engines/postgres-family/knowledge/src/declared.rs"),
]
DEFAULTED = re.compile(r"\b(?:const|fn|type) (\w+)[^;{}]*?(?:\{| = )")


def code_of(path):
    return mask_tokens(path.read_text(encoding="utf-8"), literals=True)


def tables(root):
    """The folder of each engine's knowledge that has a table."""
    return [path.relative_to(root).parents[1] for path in sorted((root / ENGINES).glob(TABLES))]


def reads(root, knowledge):
    """The name of the type of each read of the table."""
    table = knowledge / "reads.rs"
    found = {row[1] for row in ROW.finditer(code_of(root / table))}
    if not found:
        raise ValueError(f"{table}: found no read in the table")
    return found


def outside_the_table(root):
    """Reads that say everything about themselves, and that nobody can open."""
    problems = []
    for knowledge in tables(root):
        listed, declaration = reads(root, knowledge), knowledge / "reads/declaration.rs"
        if not (traits := RECIPE.findall(code_of(root / declaration))):
            raise ValueError(f"{declaration}: found no trait with a RECIPE")
        declares = re.compile(rf"\bimpl (?:{'|'.join(traits)}) for (\w+)")
        for path in sorted((root / knowledge).rglob("*.rs")):
            declared = (read[1] for read in declares.finditer(code_of(path)))
            problems += [f"{read}: {knowledge}/reads.rs has no row for it" for read in declared if read not in listed]
    return problems


def with_defaults(root):
    problems = []
    own = (path for folder in tables(root) for path in sorted((root / folder / "reads").glob("*.rs")))
    for path in (*(root / shared for shared in SHARED), *own):
        code = code_of(path)
        if (path.parent.name != "reads" or path.name == "declaration.rs") and re.search(r"\bDefault\b", code):
            problems.append(f"{path.relative_to(root)}: a type has a default")
        for trait in re.finditer(r"\bpub trait (\w+)", code):
            # `Stream<Row = Self::Row>` is a bound and no default. One can be inside another.
            body, is_shorter = code[code.index("{", trait.end()):item_end(code, trait.start())], True
            while is_shorter:
                body, is_shorter = re.subn(r"<[^<>]*>", "", body)
            problems += [f"{path.name}: {trait[1]}::{member[1]} has a default" for member in DEFAULTED.finditer(body)]
    return problems


def main():
    if problems := outside_the_table(ROOT) + with_defaults(ROOT):
        sys.exit("\n".join(problems))
    print(f"{sum(len(reads(ROOT, table)) for table in tables(ROOT))} reads in the tables")


if __name__ == "__main__":
    main()
