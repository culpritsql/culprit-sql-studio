#!/usr/bin/env python3
"""Verify provider inventories against their shared and engine-owned source declarations."""
import re
import sys
from pathlib import Path

from boundary_rust import BRACES, PATH, after_balanced, comma_separated, mask_tokens, module_surface

ROOT = Path(__file__).resolve().parent.parent
CORE_COVERAGE = Path("crates/culprit-core/src/coverage.rs")
MODEL_COVERAGE = Path("crates/culprit-model/src/coverage.rs")
KNOWLEDGE = Path("crates/engines")
SOURCE_TYPE = r"(?:(?:culprit_core|culprit_model)\s*::\s*)?Source"


def constant_values(text, rust_type):
    """Read explicit Rust constants of the given type, retaining their line numbers."""
    surface = module_surface(mask_tokens(text, literals=True))
    declaration = re.compile(rf"\bconst\s+(\w+)\s*:\s*{rust_type}\s*=")
    for match in declaration.finditer(surface):
        end = surface.index(";", match.end())
        yield match[1], text[match.end():end].strip(), text.count("\n", 0, match.start()) + 1


def paths(text):
    entries = [entry.strip() for _, entry in comma_separated(text) if entry.strip()]
    for entry in entries:
        if not PATH.fullmatch(entry):
            raise ValueError(f"expected a catalog constant, found {entry!r}")
    symbols = {re.sub(r"\s+", "", entry) for entry in entries}
    if len(symbols) != len(entries):
        raise ValueError("duplicate catalog constant in the source list")
    return symbols


def block(text, declaration):
    syntax = mask_tokens(text, literals=True)
    matches = list(re.finditer(declaration, module_surface(syntax)))
    if len(matches) != 1:
        raise ValueError(f"expected one declaration matching {declaration}")
    start = matches[0].end()
    return text[start:after_balanced(syntax, start, BRACES, "{") - 1]


def source_array(text, name):
    values = [value for symbol, value, _ in constant_values(text, rf"&\s*\[\s*{SOURCE_TYPE}\s*\]")
              if symbol == name]
    if len(values) != 1 or not (array := re.fullmatch(r"&\s*\[(.*)\]", values[0], re.S)):
        raise ValueError(f"expected one {name} Source array literal")
    return array[1]


def literal_id(value):
    if not (literal := re.fullmatch(r'"([^"\\\x00-\x1f]+)"', value)) or not literal[1].strip():
        raise ValueError(f"expected a nonempty source ID literal, found {value!r}")
    return literal[1]


def owner_inventory(owner, catalog):
    if len(set(catalog)) != len(catalog):
        raise ValueError(f"{owner}: duplicate source IDs in owner inventory")
    if not catalog:
        raise ValueError(f"{owner}: empty owner inventory")


def core_path(expression):
    name = re.sub(r"\s+", "", expression)
    if name.startswith("crate::"):
        return "culprit_core::" + name.removeprefix("crate::")
    if name.startswith(("source_id::", "telemetry::")):
        return f"culprit_core::{name}"
    return name


def core_catalog(text):
    body = block(text, r"\bmod\s+source_id\s*\{")
    all_lists = [value for name, value, _ in constant_values(body, r"&\s*\[\s*&\s*str\s*\]") if name == "ALL"]
    if len(all_lists) != 1:
        raise ValueError("expected one source_id::ALL list")
    (all_value,) = all_lists
    all_array = re.fullmatch(r"&\s*\[(.*)\]", all_value, re.S)
    if not all_array:
        raise ValueError("expected source_id::ALL array literal")
    return {core_path(entry if "::" in entry else f"source_id::{entry}") for entry in paths(all_array[1])}


def descriptor_id(value, core_descriptors):
    # Model owns the framework refusals and the SQLite query-log descriptor.
    # CURRENT_REQUEST_MEMORY shares an ID with SQL Server's native read.
    # Each provider declaration still needs its own ALL entry, even when IDs coincide.
    if reference := re.fullmatch(rf"{SOURCE_TYPE}\s*::\s*(\w+)", value):
        if reference[1] not in core_descriptors:
            raise ValueError(f"unknown shared Source descriptor {reference[1]}")
        return descriptor_id(core_descriptors[reference[1]], {})
    # Providers use struct literals and ClickHouse's source(id, reads) shorthand.
    syntax = mask_tokens(value, literals=True)
    if name := re.search(r"[{,]\s*name\s*:([^,}]+)", syntax):
        return value[name.start(1):name.end(1)].strip()
    if call := re.match(r"source\s*\(([^,]+),", syntax):
        return value[call.start(1):call.end(1)].strip()
    raise ValueError(f"cannot read the ID of Source initializer {value!r}")


def provider_id(expression, sources_file):
    # Some provider modules give a shared core ID a local name (for example memory_clerks::SOURCE_NAME).
    if alias := re.fullmatch(r"crate\s*::\s*(\w+)\s*::\s*(\w+)", expression):
        module = sources_file.with_name(f"{alias[1]}.rs")
        for name, value, _ in constant_values(mask_tokens(module.read_text(encoding="utf-8")), r"&\s*str"):
            if name == alias[2]:
                return core_path(value)
        raise ValueError(f"cannot resolve source ID {expression} in {module.name}")
    return core_path(expression)


def str_constants(text):
    return {name: value for name, value, _ in constant_values(text, r"&\s*str")}


def knowledge_text(root, owner, filename):
    return mask_tokens((root / KNOWLEDGE / owner / "knowledge/src" / filename).read_text(encoding="utf-8"))


def mysql_inventory(root, provider):
    if not (exports := re.search(r"pub\s+use\s+culprit_mysql_knowledge::reads::sources::\{([^}]+)\}", provider)):
        raise ValueError("the MySQL provider must re-export its knowledge inventory")
    exported = paths(exports[1])
    source = knowledge_text(root, "mysql", "reads/sources.rs")
    listed = paths(source_array(source, "ALL"))
    declarations = {name: value for name, value, _ in constant_values(source, SOURCE_TYPE)}
    if listed != declarations.keys() or not (listed | {"ALL"}) <= exported:
        raise ValueError("MySQL Source constants must be listed in ALL and re-exported by the provider")
    parent = str_constants(knowledge_text(root, "mysql", "reads.rs"))
    jobs = str_constants(knowledge_text(root, "mysql", "jobs.rs"))
    source_ids = []
    for value in declarations.values():
        expression = descriptor_id(value, {})
        if expression.startswith("super::"):
            expression = parent[expression.removeprefix("super::")]
        elif expression.startswith("crate::jobs::"):
            expression = jobs[expression.removeprefix("crate::jobs::")]
        source_ids.append(literal_id(expression))
    owner_inventory("MySQL", source_ids)


def sqlite_inventory(root, provider, shared):
    if not re.search(r"pub\s+use\s+culprit_sqlite_knowledge::reads::SOURCES\s+as\s+ALL\s*;", provider):
        raise ValueError("the SQLite provider must re-export its knowledge inventory")
    source = knowledge_text(root, "sqlite", "reads.rs")
    owner_ids = str_constants(source)
    declared = []
    for _, value in comma_separated(source_array(source, "SOURCES")):
        if value.strip():
            expression = descriptor_id(value.strip(), shared)
            declared.append(literal_id(owner_ids.get(expression, expression)))
    owner_inventory("SQLite", declared)
    used = []
    for name, value, _ in constant_values(provider, SOURCE_TYPE):
        if not (selector := re.fullmatch(r"declared\(reads::(\w+)\)", value)):
            raise ValueError(f"SQLite's {name} must select from the knowledge inventory")
        used.append(literal_id(owner_ids[selector[1]]))
    if sorted(used) != sorted(declared):
        raise ValueError("SQLite provider Source constants and the knowledge inventory disagree")


def clickhouse_inventory(root, provider):
    # The const loop copies the complete owner table in order, without listing markers a second time.
    expected = """&{
        let mut sources = [TABLES; READS.len()];
        let mut index = 0;
        while index < READS.len() {
            sources[index] = READS[index].source;
            index += 1;
        }
        sources
    }"""
    declarations = dict((name, value) for name, value, _ in constant_values(provider, SOURCE_TYPE))
    all_values = [value for name, value, _ in constant_values(provider, r"&\s*\[\s*Source\s*\]")
                  if name == "ALL"]
    if (declarations != {"TABLES": "Tables::READ.source"}
            or [re.sub(r"\s+", "", v) for v in all_values] != [re.sub(r"\s+", "", expected)]
            or not re.search(r"use\s+culprit_clickhouse_knowledge::reads::\{[^}]*\bREADS\b[^}]*\}", provider)):
        raise ValueError("the ClickHouse provider must project all reads from the owner table")
    names = str_constants(knowledge_text(root, "clickhouse", "reads/source_id.rs"))
    source = knowledge_text(root, "clickhouse", "reads/mod.rs")
    definitions = block(source, r"\breads!\s*\{")
    rows = re.findall(r"^\s*(\w+):\s*(\w+),\s*\"", definitions, re.M)
    if len({marker for marker, _ in rows}) != len(rows) or ("Tables", "TABLES") not in rows:
        raise ValueError("invalid ClickHouse read marker inventory")
    owner_inventory("ClickHouse", [literal_id(names[name]) for _, name in rows])


def mssql_owner_id(root, expression, value):
    if reference := re.fullmatch(r"read_sources::(\w+)::(\w+)\.id", expression):
        source = knowledge_text(root, "mssql", "read_sources.rs")
        family = block(source, rf"\bmod\s+{reference[1]}\s*\{{")
        for name, declaration, _ in constant_values(family, r"super::SourceDeclaration"):
            if name == reference[2] and (call := re.match(r'source!\s*\(\s*("[^"]+"),', declaration)):
                return literal_id(call[1])
        raise ValueError(f"missing SQL Server knowledge declaration for {expression}")
    if reference := re.fullmatch(r"culprit_mssql_knowledge::agent_jobs::(\w+)", expression):
        return literal_id(str_constants(knowledge_text(root, "mssql", "agent_jobs.rs"))[reference[1]])
    if (expression == "source.name"
            and re.search(r"let source = culprit_mssql_knowledge::suspect_pages::READ\.source;", value)):
        source = knowledge_text(root, "mssql", "suspect_pages.rs")
        if not re.search(r"pub const READ:[^=]+=[^{]+\{\s*source:\s*Source\s*\{\s*name:\s*SOURCE\s*,", source):
            raise ValueError("the suspect-pages declaration must use its owner source ID")
        return literal_id(str_constants(source)["SOURCE"])
    return None


def shared_source_values(root, coverage, core_ids, descriptors):
    named = {
        f"culprit_core::source_id::{name}": value
        for name, value in str_constants(block(coverage, r"\bmod\s+source_id\s*\{")).items()
    }
    for filename in (root / "crates/culprit-core/src/telemetry").rglob("*.rs"):
        if "tests" in filename.relative_to(root).parts or filename.stem == "tests":
            continue
        for name, value in str_constants(mask_tokens(filename.read_text(encoding="utf-8"))).items():
            named[f"culprit_core::telemetry::{name}"] = value
    for name, descriptor in descriptors.items():
        named[f"culprit_model::Source::{name}.name"] = descriptor_id(descriptor, {})
    return {literal_id(value) for ref in core_ids
            if (value := named.get(named.get(ref, ""), named.get(ref, ""))).startswith('"')}


def check_provider(root, sources_file, core_ids, core_descriptors, shared_ids):
    path = sources_file.relative_to(root)
    text = mask_tokens(sources_file.read_text(encoding="utf-8"))
    provider = sources_file.parent.parent.name
    if provider == "culprit-mysql":
        mysql_inventory(root, text)
        return
    if provider == "culprit-sqlite":
        sqlite_inventory(root, text, core_descriptors)
        return
    if provider == "culprit-clickhouse":
        clickhouse_inventory(root, text)
        return

    listed = {entry.removeprefix("self::").removeprefix("crate::sources::") for entry in paths(source_array(text, "ALL"))}
    if provider == "culprit-mssql" and not re.search(r"use\s+culprit_mssql_knowledge::read_sources\s*;", text):
        raise ValueError("SQL Server must read its source declarations from its knowledge crate")
    for name, value, line in constant_values(text, SOURCE_TYPE):
        site = f"{path}:{line}: {name}"
        if name not in listed:
            yield f"{site} is missing from this provider's ALL"
        try:
            expression = descriptor_id(value, core_descriptors)
            owner_id = mssql_owner_id(root, expression, value) if provider == "culprit-mssql" else None
            if owner_id is not None:
                exists = owner_id in shared_ids
            elif re.fullmatch(rf"{SOURCE_TYPE}\s*::\s*\w+", value) and expression.startswith('"'):
                exists = literal_id(expression) in shared_ids
            else:
                exists = provider_id(expression, sources_file) in core_ids
        except (OSError, ValueError) as error:
            yield f"{site}: {error}"
            continue
        if not exists:
            yield f"{site} uses {expression}, which is missing from core's source catalog"


def check_sources(root):
    coverage = mask_tokens((root / CORE_COVERAGE).read_text(encoding="utf-8"))
    core_ids = core_catalog(coverage)
    model = mask_tokens((root / MODEL_COVERAGE).read_text(encoding="utf-8"))
    core_descriptors = {name: value for name, value, _ in
                        constant_values(block(model, r"\bimpl\s+Source\s*\{"), "Self")}
    shared_ids = shared_source_values(root, coverage, core_ids, core_descriptors)
    manifests = sorted((root / "crates/providers").glob("*/Cargo.toml"))
    if not manifests:
        raise ValueError("no source-provider manifests found")
    for manifest in manifests:
        source_file = manifest.parent / "src/sources.rs"
        yield from check_provider(root, source_file, core_ids, core_descriptors, shared_ids)


def main():
    try:
        errors = list(check_sources(ROOT))
    except (KeyError, OSError, ValueError, RuntimeError) as error:
        print(f"check-source-catalog: {error}", file=sys.stderr)
        return 1
    for error in errors:
        print(error, file=sys.stderr)
    return int(bool(errors))


if __name__ == "__main__":
    sys.exit(main())
