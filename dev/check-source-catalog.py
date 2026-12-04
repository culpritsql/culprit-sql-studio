#!/usr/bin/env python3
"""Verify that each provider's declared sources appear in its ALL and the core catalog."""
import re
import sys
from pathlib import Path

from boundary_rust import BRACES, PATH, after_balanced, comma_separated, mask_tokens, module_surface

ROOT = Path(__file__).resolve().parent.parent
CORE_COVERAGE = Path("crates/culprit-core/src/coverage.rs")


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


def core_catalog(text):
    syntax = mask_tokens(text, literals=True)
    (mod_source_id,) = re.finditer(r"\bmod\s+source_id\s*\{", syntax)
    end = after_balanced(syntax, mod_source_id.end(), BRACES, "{")
    body = text[mod_source_id.end():end - 1]
    all_lists = [value for name, value, _ in constant_values(body, r"&\s*\[\s*&\s*str\s*\]") if name == "ALL"]
    if len(all_lists) != 1:
        raise ValueError("expected one source_id::ALL list")
    (all_value,) = all_lists
    all_array = re.fullmatch(r"&\s*\[(.*)\]", all_value, re.S)
    if not all_array:
        raise ValueError("expected source_id::ALL array literal")
    return {core_path(entry if "::" in entry else f"source_id::{entry}") for entry in paths(all_array[1])}


def descriptor_id(value, core_descriptors):
    # Core owns the SHARED_RESOURCE_DETAILS refusal and the SQLite QUERY_LOG descriptor.
    # Core's CURRENT_REQUEST_MEMORY refusal shares an ID with SQL Server's native read.
    # Each provider declaration still needs its own ALL entry, even when IDs coincide.
    if reference := re.fullmatch(r"(?:culprit_core\s*::\s*)?Source\s*::\s*(\w+)", value):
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


def check_provider(root, sources_file, core_ids, core_descriptors):
    path = sources_file.relative_to(root)
    text = mask_tokens(sources_file.read_text(encoding="utf-8"))
    source_type = r"(?:culprit_core\s*::\s*)?Source"
    all_lists = [(value, line) for name, value, line in constant_values(text, rf"&\s*\[\s*{source_type}\s*\]")
                 if name == "ALL"]
    if len(all_lists) != 1:
        raise ValueError(f"{path}: expected one ALL source list")
    (all_value, all_line), = all_lists
    all_array = re.fullmatch(r"&\s*\[(.*)\]", all_value, re.S)
    if not all_array:
        raise ValueError(f"{path}:{all_line}: expected ALL to list the Source constants")
    listed = {entry.removeprefix("self::").removeprefix("crate::sources::") for entry in paths(all_array[1])}
    for name, value, line in constant_values(text, source_type):
        site = f"{path}:{line}: {name}"
        if name not in listed:
            yield f"{site} is missing from this provider's ALL"
        try:
            expression = descriptor_id(value, core_descriptors)
            canonical_ref = provider_id(expression, sources_file)
        except (OSError, ValueError) as error:
            yield f"{site}: {error}"
            continue
        if canonical_ref not in core_ids:
            yield f"{site} uses {expression}, which is missing from core's source catalog"


def check_sources(root):
    coverage = mask_tokens((root / CORE_COVERAGE).read_text(encoding="utf-8"))
    core_ids = core_catalog(coverage)
    syntax = mask_tokens(coverage, literals=True)
    (impl_source,) = re.finditer(r"\bimpl\s+Source\s*\{", syntax)
    end = after_balanced(syntax, impl_source.end(), BRACES, "{")
    core_descriptors = {name: value for name, value, _ in
                        constant_values(coverage[impl_source.end():end - 1], "Self")}
    manifests = sorted((root / "crates/providers").glob("*/Cargo.toml"))
    if not manifests:
        raise ValueError("no source-provider manifests found")
    for manifest in manifests:
        source_file = manifest.parent / "src/sources.rs"
        yield from check_provider(root, source_file, core_ids, core_descriptors)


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
