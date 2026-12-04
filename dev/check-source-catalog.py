#!/usr/bin/env python3
"""Verify that each provider exposes its declared sources and that their IDs exist."""
import re
import sys
from pathlib import Path

from boundary_rust import BRACES, PATH, after_balanced, comma_separated, mask_tokens, module_surface

ROOT = Path(__file__).resolve().parent.parent
CORE_COVERAGE = Path("crates/culprit-core/src/coverage.rs")
MODEL_COVERAGE = Path("crates/culprit-model/src/coverage.rs")
SOURCE = r"(?:(?:culprit_core|culprit_model)\s*::\s*)?Source"
SOURCE_LIST = rf"&\s*\[\s*{SOURCE}\s*\]"
STR = r"&\s*str"
ID_LITERAL = re.compile(r'"[\w .-]+"')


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
    return {re.sub(r"\s+", "", entry) for entry in entries}


def core_path(expression):
    name = re.sub(r"\s+", "", expression)
    if name.startswith("crate::"):
        return "culprit_core::" + name.removeprefix("crate::")
    if name.startswith(("source_id::", "telemetry::")):
        return f"culprit_core::{name}"
    return name


def item_body(text, pattern):
    syntax = mask_tokens(text, literals=True)
    matches = list(re.finditer(pattern, module_surface(syntax)))
    if len(matches) != 1:
        raise ValueError(f"expected a single match for {pattern}")
    (match,) = matches
    end = after_balanced(syntax, match.end(), BRACES, "{")
    return text[match.end():end - 1]


def array_items(text, name, rust_type):
    all_lists = [value for key, value, _ in constant_values(text, rust_type) if key == name]
    if len(all_lists) != 1:
        raise ValueError(f"expected one {name} source list")
    (all_value,) = all_lists
    all_array = re.fullmatch(r"&\s*\[(.*)\]", all_value, re.S)
    if not all_array:
        raise ValueError(f"expected {name} to be an array literal")
    return all_array[1]


def core_catalog(text):
    body = item_body(text, r"\bmod\s+source_id\s*\{")
    return {core_path(entry if "::" in entry else f"source_id::{entry}")
            for entry in paths(array_items(body, "ALL", rf"&\s*\[\s*{STR}\s*\]"))}


def descriptor_id(value, core_descriptors):
    # Model owns the shared refusal and query-log descriptors.
    # Each provider declaration still needs its own ALL entry, even when IDs coincide.
    if reference := re.fullmatch(rf"{SOURCE}\s*::\s*(\w+)", value):
        if reference[1] not in core_descriptors:
            raise ValueError(f"unknown core Source descriptor {reference[1]}")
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


def check_list(root, sources_file, text, resolve_id, descriptors, *, imported=None):
    path = sources_file.relative_to(root)
    listed = {entry.removeprefix("self::").removeprefix("crate::sources::")
              for entry in paths(array_items(text, "ALL", SOURCE_LIST))}
    declared = {name: (value, line) for name, value, line in constant_values(text, SOURCE)}
    for name, declaration in (imported or {}).items():
        if name in declared:
            raise ValueError(f"{path}: conflicting declaration for {name}")
        declared[name] = declaration
    for name in sorted(listed - declared.keys()):
        yield f"{path}: ALL names undeclared source {name}"
    for name, (value, line) in declared.items():
        site = f"{path}:{line}: {name}"
        if name not in listed:
            yield f"{site} is missing from this provider's ALL"
        try:
            resolve_id(descriptor_id(value, descriptors), value)
        except (OSError, ValueError) as error:
            yield f"{site}: {error}"


def read_module(base, *modules):
    stem = base.joinpath(*modules)
    path = stem.with_suffix(".rs")
    if not path.is_file():
        path = stem / "mod.rs"
    return mask_tokens(path.read_text(encoding="utf-8"))


def literal_id(expression, constants):
    value = constants.get(expression, expression)
    if not ID_LITERAL.fullmatch(value):
        raise ValueError(f"cannot resolve source ID {expression} to a declared literal")
    return value


def string_constants(text):
    return {name: value for name, value, _ in constant_values(text, STR)}


def owner_id(expression, value, owner):
    # Check only the owner declaration forms used by the source inventories.
    if match := re.fullmatch(r"read_sources::(\w+)::(\w+)\.id", expression):
        body = item_body(read_module(owner, "read_sources"), rf"\bmod\s+{match[1]}\s*\{{")
        declarations = {name: value for name, value, _ in constant_values(body, r"super::SourceDeclaration")}
        declared = re.fullmatch(r'source!\s*\(\s*("[^"]+")\s*,.*\)', declarations.get(match[2], ""), re.S)
        if declared:
            return literal_id(declared[1], {})
    if match := re.fullmatch(r"culprit_mssql_knowledge::(\w+)::(\w+)", expression):
        return literal_id(match[2], string_constants(read_module(owner, match[1])))
    if expression == "source.name":
        match = re.search(r"\blet source = culprit_mssql_knowledge::(\w+)::READ\.source;", value)
        if match:
            module = read_module(owner, match[1])
            reads = {name: value for name, value, _ in constant_values(module, r"DeclaredRead\s*<[^>]+>")}
            return literal_id(descriptor_id(reads.get("READ", ""), {}), string_constants(module))
    raise ValueError(f"cannot resolve owner source ID {expression}")


def imports(text, prefix):
    match = re.search(rf"\bpub use {re.escape(prefix)}::\{{([^}}]+)\}}\s*;", text)
    if not match:
        return {}
    line = text.count("\n", 0, match.start()) + 1
    return {name: line for name in paths(match[1])}


def check_provider(root, sources_file, core_ids, descriptors):
    path = sources_file.relative_to(root)
    text = mask_tokens(sources_file.read_text(encoding="utf-8"))
    engine = sources_file.parent.parent.name.removeprefix("culprit-")
    owner = root / "crates/engines" / engine / "knowledge/src"
    try:
        if "ALL" in imports(text, "culprit_mysql_knowledge::reads::sources"):
            sources = owner / "reads/sources.rs"

            def mysql_id(expression, _):
                if match := re.fullmatch(r"(crate::jobs|super)::(\w+)", expression):
                    module = {"crate::jobs": "jobs", "super": "reads"}[match[1]]
                    return literal_id(match[2], string_constants(read_module(owner, module)))
                return literal_id(expression, {})

            yield from check_list(root, sources, read_module(owner, "reads", "sources"), mysql_id, descriptors)
        elif re.search(r"\bpub use culprit_sqlite_knowledge::reads::SOURCES as ALL\s*;", text):
            reads = read_module(owner, "reads")
            constants = string_constants(reads)
            listed = {literal_id(descriptor_id(item.strip(), descriptors), constants)
                      for _, item in comma_separated(array_items(reads, "SOURCES", SOURCE_LIST)) if item.strip()}
            for name, value, line in constant_values(text, SOURCE):
                call = re.fullmatch(r"declared\(reads::(\w+)\)", value)
                if not call or literal_id(call[1], constants) not in listed:
                    yield f"{path}:{line}: {name} is missing from this provider's ALL"
        elif re.search(r"\buse culprit_clickhouse_knowledge::reads::", text):
            yield from check_read_projection(path, text, owner)
        else:
            model_ids = {name: descriptor_id(value, {}) for name, value in descriptors.items()}
            imported = {}
            timescale = imports(text, "culprit_postgres_knowledge::timescale::jobs")
            if timescale:
                declarations = {name: value for name, value, _ in
                                constant_values(read_module(owner, "timescale", "jobs"), SOURCE)}
                for name, line in timescale.items():
                    if name not in declarations:
                        raise ValueError(f"re-export {name} has no owner Source declaration")
                    imported[name] = declarations[name], line
            owner_values = {value for value, _ in imported.values()}

            def resolve_id(expression, value):
                if value in owner_values:
                    return literal_id(expression, {})
                if expression in model_ids.values():
                    # The compatibility catalog still inventories the shared descriptors.
                    expression = next(f"source_id::{name}" for name, literal in model_ids.items() if literal == expression)
                if expression.startswith(("read_sources::", "culprit_mssql_knowledge::")) or expression == "source.name":
                    return owner_id(expression, value, owner)
                if provider_id(expression, sources_file) not in core_ids:
                    raise ValueError(f"uses {expression}, which is missing from core's source catalog")

            yield from check_list(root, sources_file, text, resolve_id, descriptors, imported=imported)
    except (OSError, ValueError) as error:
        raise ValueError(f"{path}: {error}") from error


def check_read_projection(path, text, owner):
    # The provider projects the entire macro-generated list via a const loop.
    # Reject another projection shape so a source cannot be omitted silently.
    projection = r"pubconstALL:&\[Source\]=&\{letmutsources=\[TABLES;READS\.len\(\)\];letmutindex=0;" \
                 r"whileindex<READS\.len\(\)\{sources\[index\]=READS\[index\]\.source;index\+=1;\}sources\};"
    if not re.search(projection, re.sub(r"\s+", "", text)):
        raise ValueError("expected ALL to project every owner READS entry")
    reads = read_module(owner, "reads")
    if "pubconstREADS:&[Read]=&[$($marker::READ),+];" not in re.sub(r"\s+", "", reads):
        raise ValueError("expected the owner macro to inventory every read")
    entries = item_body(reads, r"\breads!\s*\{")
    sources = string_constants(read_module(owner, "reads", "source_id"))
    markers = set()
    for entry in mask_tokens(entries, literals=True).split(";"):
        if not entry.strip():
            continue
        match = re.match(r"\s*(\w+)\s*:\s*(\w+)\s*,", entry)
        if not match or match[1] in markers:
            raise ValueError("expected distinct read markers with named source IDs")
        literal_id(match[2], sources)
        markers.add(match[1])
    for name, value, line in constant_values(text, SOURCE):
        if not (match := re.fullmatch(r"(\w+)::READ\.source", value)) or match[1] not in markers:
            yield f"{path}:{line}: {name} is missing from this provider's ALL"


def check_sources(root):
    coverage = mask_tokens((root / CORE_COVERAGE).read_text(encoding="utf-8"))
    core_ids = core_catalog(coverage)
    model = mask_tokens((root / MODEL_COVERAGE).read_text(encoding="utf-8"))
    body = item_body(model, r"\bimpl\s+Source\s*\{")
    descriptors = {name: value for name, value, _ in constant_values(body, "Self")}
    manifests = sorted((root / "crates/providers").glob("*/Cargo.toml"))
    if not manifests:
        raise ValueError("no source-provider manifests found")
    for manifest in manifests:
        source_file = manifest.parent / "src/sources.rs"
        yield from check_provider(root, source_file, core_ids, descriptors)


def main():
    try:
        errors = list(check_sources(ROOT))
    except (OSError, ValueError, RuntimeError) as error:
        print(f"check-source-catalog: {error}", file=sys.stderr)
        return 1
    for error in errors:
        print(error, file=sys.stderr)
    return int(bool(errors))


if __name__ == "__main__":
    sys.exit(main())
