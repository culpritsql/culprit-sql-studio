#!/usr/bin/env python3
"""Verify that each provider exposes its declared sources and that their IDs exist."""
import re
import sys
from pathlib import Path

from boundary_rust import BRACES, PATH, USE, after_balanced, comma_separated, import_paths, mask_tokens, module_surface

ROOT = Path(__file__).resolve().parent.parent
CORE_COVERAGE = Path("crates/culprit-core/src/coverage.rs")
MODEL_COVERAGE = Path("crates/culprit-model/src/coverage.rs")
SHARED_ID_OWNERS = {
    "culprit_model": "crates/culprit-model/src",
    "culprit_protocol": "crates/culprit-protocol/src",
    "culprit_clickhouse_knowledge": "crates/engines/clickhouse/knowledge/src",
    "culprit_mysql_knowledge": "crates/engines/mysql/knowledge/src",
    "culprit_postgres_knowledge": "crates/engines/postgres/knowledge/src",
    "culprit_sqlite_knowledge": "crates/engines/sqlite/knowledge/src",
    "culprit_yugabyte_knowledge": "crates/engines/yugabyte/knowledge/src",
}
SOURCE = r"(?:(?:culprit_core|culprit_model)\s*::\s*)?Source"
SOURCE_LIST = rf"&\s*\[\s*{SOURCE}\s*\]"
STR = r"&\s*str"
ID_LITERAL = re.compile(r'"[\w .-]+"')
MODEL_SOURCE = re.compile(r"culprit_model::coverage::sources::(\w+)")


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


def check_list(root, sources_file, text, resolve_id, descriptors, *, imported=None, reexported=None, source_id=descriptor_id):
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
    if reexported is not None:
        for name in sorted(listed - reexported):
            yield f"{path}: {name} is listed in ALL but is not re-exported by the provider"
        if not declared:
            raise ValueError(f"{path}: empty owner inventory")
    resolved_ids = set()
    for name, (value, line) in declared.items():
        site = f"{path}:{line}: {name}"
        if name not in listed:
            yield f"{site} is missing from this provider's ALL"
        try:
            resolved = resolve_id(name, source_id(value, descriptors), value)
        except (OSError, ValueError) as error:
            yield f"{site}: {error}"
            continue
        if reexported is not None:
            identity = source_key(resolved)
            if identity in resolved_ids:
                yield f"{site}: duplicate source ID {resolved} in owner inventory"
            resolved_ids.add(identity)


def read_module(base, *modules):
    stem = base.joinpath(*modules)
    path = stem.with_suffix(".rs")
    if not path.is_file():
        path = stem / "mod.rs"
    return mask_tokens(path.read_text(encoding="utf-8"))


def literal_id(expression, constants, *, root=None):
    value = constants.get(expression, expression)
    if root is not None and (common := MODEL_SOURCE.fullmatch(value)):
        value = model_source_constants(root).get(common[1], value)
    if not ID_LITERAL.fullmatch(value) or not value[1:-1].strip():
        raise ValueError(f"cannot resolve source ID {expression} to a declared literal")
    return value


def string_constants(text):
    return {name: value for name, value, _ in constant_values(text, STR)}


def named_owner_exports(text, crate):
    """Read single and grouped named exports, retaining aliases and their declaration locations."""
    pattern = rf"\bpub\s+use\s+{crate}::((?:\w+::)+)(\{{[^{{}}]+\}}|\w+(?:\s+as\s+\w+)?)\s*;"
    for export in re.finditer(pattern, text):
        modules = export[1].removesuffix("::").split("::")
        line = text.count("\n", 0, export.start()) + 1
        for entry in export[2].strip("{}").split(","):
            if names := re.fullmatch(r"\s*(\w+)(?:\s+as\s+(\w+))?\s*", entry):
                yield names[2] or names[1], modules, names[1], line


def model_source_constants(root):
    model = mask_tokens((root / MODEL_COVERAGE).read_text(encoding="utf-8"))
    parent = {f"super::{key}": value for key, value in string_constants(model).items()}
    sources = string_constants(item_body(model, r"\bmod\s+sources\s*\{"))
    return {key: parent.get(value, value) for key, value in sources.items()}


def source_imports(text, *, public_only):
    for statement in USE.finditer(module_surface(mask_tokens(text, literals=True))):
        if public_only and (statement[1] or "").strip() != "pub":
            continue
        end = text.index(";", statement.end())
        yield from import_paths(text[statement.end():end])


def catalog_imports(root, text, namespace, catalog):
    """Resolve named imports used by ALL, including module-private aliases in source_id."""
    model_sources = None
    for path, binding in source_imports(text, public_only=namespace != "source_id"):
        reference = f"culprit_core::{namespace}::{binding}"
        if reference not in catalog:
            continue
        if path[:-1] == ("culprit_model", "coverage", "sources"):
            if model_sources is None:
                model_sources = model_source_constants(root)
            yield reference, literal_id(path[-1], model_sources)
        elif path[0] in SHARED_ID_OWNERS or path[0] == "culprit_mssql":
            yield reference, "::".join(path)


def sql_source_exports(text, owner):
    for name, modules, original, line in named_owner_exports(text, "crate"):
        sources = {key: value for key, value, _ in constant_values(read_module(owner, *modules), SOURCE)}
        if original not in sources:
            raise ValueError(f"re-export {original} has no owner Source declaration")
        yield name, (sources[original], line)


def resolve_export(root, owner, path, seen=()):
    """Follow a named public export or source descriptor to its declaring module."""
    if path in seen:
        raise ValueError(f"circular source export through {'::'.join(path)}")
    *modules, symbol = path
    text = read_module(owner, *(modules or ["lib"]))
    if symbol.endswith(".name"):
        name = symbol.removesuffix(".name")
        declarations = {key: value for key, value, _ in constant_values(text, SOURCE)}
        if name not in declarations:
            if seen:
                raise ValueError(f"missing parent source {name}")
            raise ValueError(f"cannot resolve source ID {symbol}")
        read = scan_id_reader(root, owner) if modules == ["scan_sources"] else descriptor_id
        return literal_id(read(declarations[name], {}), string_constants(text), root=root)
    constants = string_constants(text)
    if symbol in constants:
        value = constants[symbol]
        if parent := re.fullmatch(r"super::(\w+\.name)", value):
            return resolve_export(root, owner, (*modules[:-1], parent[1]), (*seen, path))
        return literal_id(symbol, constants, root=root)
    for exported, alias in source_imports(text, public_only=True):
        if alias == symbol:
            target = exported[1:] if exported[0] == "crate" else (*modules, *exported)
            return resolve_export(root, owner, target, (*seen, path))
    raise ValueError(f"cannot resolve source ID {symbol} in {'::'.join(path)}")


def shared_id(root, constants, reference):
    """An ALL entry may name a declaration directly or via a Core constant."""
    value = constants.get(reference, reference)
    if value.startswith("culprit_mssql::"):
        owner = root / "crates/engines/mssql/knowledge/src"
        expression = value.removeprefix("culprit_mssql::")
        if not expression.startswith("read_sources::"):
            expression = f"crate::{expression}"
        return owner_id(root, expression, "", owner)
    if value in constants or ID_LITERAL.fullmatch(value):
        return literal_id(value, constants)
    crate, *path = value.split("::")
    if crate in SHARED_ID_OWNERS and path:
        return resolve_export(root, root / SHARED_ID_OWNERS[crate], tuple(path))
    raise ValueError(f"cannot resolve source ID {reference} via {value}")


def shared_source_values(root, core_coverage, core_ids, descriptors):
    source_ids = item_body(core_coverage, r"\bmod\s+source_id\s*\{")
    constants = {core_path(f"source_id::{name}"): value for name, value in string_constants(source_ids).items()}
    constants.update(catalog_imports(root, source_ids, "source_id", core_ids))
    telemetry = root / "crates/culprit-core/src/telemetry"
    for path in telemetry.rglob("*.rs"):
        if path.stem == "tests" or "tests" in path.relative_to(telemetry).parts:
            continue
        text = mask_tokens(path.read_text(encoding="utf-8"))
        constants.update({core_path(f"telemetry::{name}"): value for name, value in string_constants(text).items()})
        constants.update(catalog_imports(root, text, "telemetry", core_ids))
    constants.update({f"culprit_model::Source::{name}.name": descriptor_id(value, {})
                      for name, value in descriptors.items()})
    values = [shared_id(root, constants, reference) for reference in sorted(core_ids)]
    check_owner_ids(values)
    return set(values)


def source_key(name):
    """Match culprit_model::coverage::same_source for the ASCII built-in identifiers."""
    return name.lower().replace(" ", "_")


def check_owner_ids(ids):
    if not ids:
        raise ValueError("empty owner inventory")
    owners = {}
    for name in ids:
        identity = source_key(name)
        if identity in owners:
            raise ValueError(f"duplicate source IDs in owner inventory: {owners[identity]} and {name}")
        owners[identity] = name


def owner_id(root, expression, value, owner):
    # Check only the owner declaration forms used by the source inventories.
    if match := re.fullmatch(r"read_sources::(\w+)::(\w+)\.id", expression):
        body = item_body(read_module(owner, "read_sources"), rf"\bmod\s+{match[1]}\s*\{{")
        declarations = {name: value for name, value, _ in constant_values(body, r"super::SourceDeclaration")}
        declared = re.fullmatch(r"source!\s*\(\s*([^,]+),.*\)", declarations.get(match[2], ""), re.S)
        if declared:
            return literal_id(declared[1].strip(), {}, root=root)
    if match := re.fullmatch(r"crate::((?:\w+::)+)(\w+)", expression):
        modules = match[1].removesuffix("::").split("::")
        return literal_id(match[2], string_constants(read_module(owner, *modules)))
    if expression == "source.name":
        match = re.search(r"\blet source = crate::(\w+)::READ\.source;", value)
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


def declared_read_ids(root, owner, enum):
    """Use the declared native selector's actual name in the source-producing macro."""
    lib = read_module(owner, "lib")
    declaration = item_body(lib, r"\bmacro_rules!\s*reads\s*\{")
    if not re.search(rf"\bimpl\s+{enum}\s*\{{", declaration) or not re.search(
            r"Self::\$kind\s*=>\s*Source\s*\{\s*name\s*:\s*\$name\b", declaration):
        raise ValueError(f"{enum} has no declared read-to-source translation")
    entries = item_body(lib, r"\breads!\s*\{")
    ids = {}
    for _, entry in comma_separated(entries):
        if not entry.strip():
            continue
        match = re.fullmatch(
            rf'\s*(\w+)(?:\([^()]*\))?\s*=>\s*\(\s*("[^"]+"|(?:\w+::)+\w+\.name|{MODEL_SOURCE.pattern})\s*,.*\)\s*',
            entry, re.S,
        )
        if not match or match[1] in ids:
            raise ValueError(f"invalid or duplicate {enum} read declaration")
        expression = match[2]
        if expression.endswith(".name"):
            *modules, name = expression.removesuffix(".name").split("::")
            sources = {key: value for key, value, _ in constant_values(read_module(owner, *modules), SOURCE)}
            if name not in sources:
                raise ValueError(f"{enum} read references an undeclared source {expression}")
            expression = descriptor_id(sources[name], {})
        ids[match[1]] = literal_id(expression, {}, root=root)
    return ids


def scan_id_reader(root, owner):
    """Resolve the same read selector for a provider and for an imported catalog ID."""
    engine = owner.parents[1].name
    owners = {
        "postgres": {"PostgresRead": owner, "FamilyRead": root / "crates/engines/postgres-family/knowledge/src"},
        "yugabyte": {"DocdbRead": owner},
    }.get(engine, {})
    selectors = {}

    def declared_id(value, descriptors):
        if reference := re.fullmatch(r"(?:Source\s*\{\s*delivers\s*:\s*&\[[^]]*\],\s*\.\.)?"
                                     r"(\w+)::(\w+)\.source\(\)\s*\}?", value):
            enum, selector = reference.groups()
            if enum not in owners:
                raise ValueError(f"unknown source selector owner {enum}")
            if enum not in selectors:
                selectors[enum] = declared_read_ids(root, owners[enum], enum)
            if selector not in selectors[enum]:
                raise ValueError(f"unknown source selector {enum}::{selector}")
            return selectors[enum][selector]
        return descriptor_id(value, descriptors)

    return declared_id


def check_scan_sources(root, owner, descriptors, shared_ids):
    inventory = owner / "scan_sources.rs"
    text = read_module(owner, "scan_sources")
    imported = {}
    timescale = imports(text, "crate::timescale::jobs")
    if timescale:
        declarations = dict((key, value) for key, value, _ in constant_values(read_module(owner, "timescale", "jobs"), SOURCE))
        for name, line in timescale.items():
            if name not in declarations:
                raise ValueError(f"re-export {name} has no owner Source declaration")
            imported[name] = declarations[name], line

    def verify_id(name, expression, _value):
        if reference := re.fullmatch(r"crate::(\w+)::(\w+)", expression):
            expression = literal_id(reference[2], string_constants(read_module(owner, reference[1])))
        resolved = literal_id(expression, {}, root=root)
        if name not in imported and resolved not in shared_ids:
            raise ValueError(f"uses {resolved}, which is missing from core's source catalog")
        return resolved

    listed = paths(array_items(text, "ALL", SOURCE_LIST))
    yield from check_list(root, inventory, text, verify_id, descriptors, imported=imported, reexported=listed,
                          source_id=scan_id_reader(root, owner))


def exports_source_list(text, source):
    for statement in USE.finditer(module_surface(mask_tokens(text, literals=True))):
        if statement[1] and statement[1].strip() == "pub":
            end = text.index(";", statement.end())
            if (source, "ALL") in import_paths(text[statement.end():end]):
                return True
    return False


def check_provider(root, sources_file, core_ids, descriptors, shared_ids):
    path = sources_file.relative_to(root)
    engine = sources_file.parents[2].name
    owner = root / "crates/engines" / engine / "knowledge/src"
    try:
        if not sources_file.is_file():
            driver = read_module(sources_file.parent, "lib")
            if engine != "yugabyte" or not re.search(r"\bpub use culprit_yugabyte_knowledge::scan_sources as sources\s*;", driver):
                raise ValueError("provider has no source inventory")
            yield from check_scan_sources(root, owner, descriptors, shared_ids)
            return
        text = mask_tokens(sources_file.read_text(encoding="utf-8"))
        if engine == "mssql":
            if not re.fullmatch(r"\s*pub use culprit_mssql_knowledge::sources::\*\s*;\s*", text):
                raise ValueError("expected the provider to expose the complete SQL Server source inventory")
            sources_file = owner / "sources.rs"
            text = read_module(owner, "sources")
        if engine == "postgres" and "scan_sources" in text:
            if not re.fullmatch(r"\s*pub use culprit_postgres_knowledge::scan_sources::\*\s*;\s*", text):
                raise ValueError("expected the provider to expose the complete PostgreSQL scan source inventory")
            yield from check_scan_sources(root, owner, descriptors, shared_ids)
        elif engine == "mysql":
            exported = imports(text, "culprit_mysql_knowledge::reads::sources")
            if "ALL" not in exported:
                raise ValueError("expected the provider to re-export the owner ALL list")
            sources = owner / "reads/sources.rs"

            def mysql_id(_name, expression, _value):
                if match := re.fullmatch(r"(crate::jobs|super)::(\w+)", expression):
                    module = {"crate::jobs": "jobs", "super": "reads"}[match[1]]
                    return literal_id(match[2], string_constants(read_module(owner, module)))
                return literal_id(expression, {}, root=root)

            yield from check_list(root, sources, read_module(owner, "reads", "sources"), mysql_id, descriptors,
                                  reexported=exported.keys())
        elif exports_source_list(text, ("culprit_sqlite_knowledge", "reads", "SOURCES")):
            reads = read_module(owner, "reads")
            constants = string_constants(reads)
            declared = {name: value for name, value, _ in constant_values(reads, SOURCE)}
            members = paths(array_items(reads, "SOURCES", SOURCE_LIST))
            for missing in sorted(declared.keys() - members):
                yield f"{path}: owner inventory SOURCES omits {missing}"
            check_owner_ids([literal_id(descriptor_id(declared.get(member, member), descriptors), constants, root=root)
                             for member in sorted(members)])
            for name, _, line in constant_values(text, SOURCE):
                yield f"{path}:{line}: {name} redeclares a source outside its owner"
        elif re.search(r"\buse culprit_clickhouse_knowledge::reads::", text):
            yield from check_read_projection(path, text, owner)
        else:
            imported = dict(sql_source_exports(text, owner)) if engine == "mssql" else {}
            timescale = imports(text, "culprit_postgres_knowledge::timescale::jobs")
            if timescale:
                declarations = {name: value for name, value, _ in
                                constant_values(read_module(owner, "timescale", "jobs"), SOURCE)}
                for name, line in timescale.items():
                    if name not in declarations:
                        raise ValueError(f"re-export {name} has no owner Source declaration")
                    imported[name] = declarations[name], line

            def resolve_id(name, expression, value):
                if name in imported:
                    if engine != "mssql":
                        return literal_id(expression, {})
                    if expression.startswith("crate::read_sources::"):
                        expression = expression.removeprefix("crate::")
                    resolved = (literal_id(expression, {}) if ID_LITERAL.fullmatch(expression)
                                else owner_id(root, expression, value, owner))
                    if resolved not in shared_ids:
                        raise ValueError(f"uses {expression}, which is missing from core's source catalog")
                    return resolved
                if re.fullmatch(rf"{SOURCE}\s*::\s*\w+", value) and ID_LITERAL.fullmatch(expression):
                    known = expression in shared_ids
                elif match := re.fullmatch(r"culprit_model::Source::(\w+)\.name", expression):
                    known = match[1] in descriptors and descriptor_id(descriptors[match[1]], {}) in shared_ids
                elif (engine == "mssql"
                      and (expression.startswith(("read_sources::", "crate::"))
                           or expression == "source.name")):
                    if expression.startswith("read_sources::") and not re.search(
                            r"use\s+crate::read_sources\s*;", text):
                        raise ValueError("read_sources must be imported from the SQL Server knowledge crate")
                    known = owner_id(root, expression, value, owner) in shared_ids
                else:
                    known = provider_id(expression, sources_file) in core_ids
                if not known:
                    raise ValueError(f"uses {expression}, which is missing from core's source catalog")

            yield from check_list(root, sources_file, text, resolve_id, descriptors, imported=imported)
    except (OSError, ValueError) as error:
        raise ValueError(f"{path}: {error}") from error


def check_read_projection(path, text, owner):
    # The provider projects the entire macro-generated list via a const loop.
    # Reject another projection shape so a source cannot be omitted silently.
    projection = r"pubconstALL:&\[Source\]=&\{letmutsources=\[TABLES;READS\.len\(\)\];letmutindex=0;" \
                 r"whileindex<READS\.len\(\)\{sources\[index\]=READS\[index\]\.source;index\+=1;\}sources\};"
    if (not re.search(projection, re.sub(r"\s+", "", text))
            or not re.search(r"use\s+culprit_clickhouse_knowledge::reads::\{[^}]*\bREADS\b[^}]*\}", text)):
        raise ValueError("expected ALL to project every owner READS entry")
    reads = read_module(owner, "reads")
    if "pubconstREADS:&[Read]=&[$($marker::READ),+];" not in re.sub(r"\s+", "", reads):
        raise ValueError("expected the owner macro to inventory every read")
    entries = item_body(reads, r"\breads!\s*\{")
    sources = string_constants(read_module(owner, "reads", "source_id"))
    markers = set()
    source_ids = []
    for entry in mask_tokens(entries, literals=True).split(";"):
        if not entry.strip():
            continue
        match = re.match(r"\s*(\w+)\s*:\s*(\w+)\s*,", entry)
        if not match or match[1] in markers:
            raise ValueError("expected distinct read markers with named source IDs")
        source_ids.append(literal_id(match[2], sources))
        markers.add(match[1])
    check_owner_ids(source_ids)
    for name, value, line in constant_values(text, SOURCE):
        if not (match := re.fullmatch(r"(\w+)::READ\.source", value)) or match[1] not in markers:
            yield f"{path}:{line}: {name} is missing from this provider's ALL"


def check_sources(root):
    coverage = mask_tokens((root / CORE_COVERAGE).read_text(encoding="utf-8"))
    core_ids = core_catalog(coverage)
    model = mask_tokens((root / MODEL_COVERAGE).read_text(encoding="utf-8"))
    body = item_body(model, r"\bimpl\s+Source\s*\{")
    descriptors = {name: value for name, value, _ in constant_values(body, "Self")}
    shared_ids = shared_source_values(root, coverage, core_ids, descriptors)
    manifests = sorted(root.glob("crates/engines/*/provider/Cargo.toml"))
    if not manifests:
        raise ValueError("no source-provider manifests found")
    for manifest in manifests:
        source_file = manifest.parent / "src/sources.rs"
        yield from check_provider(root, source_file, core_ids, descriptors, shared_ids)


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
