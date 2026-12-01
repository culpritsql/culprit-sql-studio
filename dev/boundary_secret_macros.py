"""Read local item catalogs through tagged compile_error! messages in rustc's JSON diagnostics."""
import json
import os
import re
from subprocess import run as run_compiler
from time import perf_counter

from boundary_rust import (
    BRACES, PARENTHESES, BRACKETS, Module, after_balanced, blank_ranges, mask_tokens, production_source,
)

DELIMITERS = {"{": BRACES, "(": PARENTHESES, "[": BRACKETS}
DEFINITION = re.compile(r"\bmacro_rules\s*!\s*((?:r#)?\w+)\s*([({\[])")
INVOCATION = re.compile(r"\b((?:r#)?\w+)\s*!\s*([({\[])")
ITEM = re.compile(r"\b(?:struct|enum|union|impl|type)\s+(?:<|\$?\s*\w+)")
TAG = "CULPRIT_ITEM_CATALOG:"


def catalog_arms(module, definition):
    """Keep each original matcher paired with the tokens it substitutes."""
    name, delimiter = definition.groups()
    close = after_balanced(module.syntax, definition.end(), DELIMITERS[delimiter], delimiter) - 1
    pos = definition.end()
    arms = []
    while start := re.match(r"[\s;,]*([({\[])", module.syntax[pos:close]):
        pos += start.end()
        end = after_balanced(module.syntax, pos, DELIMITERS[start[1]], start[1])
        matcher = module.body[pos-1:end]
        arrow = re.match(r"\s*=>\s*([({\[])", module.syntax[end:])
        if not arrow:
            raise RuntimeError(f"{module.path}: unsupported matcher in {name}")
        pos = end + arrow.end()
        end = after_balanced(module.syntax, pos, DELIMITERS[arrow[1]], arrow[1])
        arms.append((matcher, module.body[pos:end-1]))
        pos = end
    if not arms or module.syntax[pos:close].strip(" \t\r\n;,"):
        raise RuntimeError(f"{module.path}: unsupported macro_rules! catalog {name}")
    return tuple(arms)


def catalog_definitions(target):
    macros = {}
    for index, module in enumerate(target.modules):
        ranges = []
        for definition in DEFINITION.finditer(module.surface):
            if ranges and definition.start() < ranges[-1][1]:
                continue
            name, delimiter = definition.groups()
            end = after_balanced(module.syntax, definition.end(), DELIMITERS[delimiter], delimiter)
            if ITEM.search(module.syntax, definition.end(), end):
                macros[module.name, name] = catalog_arms(module, definition)
            # Braces are already masked on the production module surface. The intrinsic trait check
            # also reads function bodies, so it must exclude all uncalled macro templates.
            if target.include_tests or delimiter != "{":
                ranges.append((definition.end(), end - 1))
        if ranges:
            target.modules[index] = Module(module.path, module.name, module.body, blank_ranges(module.syntax, ranges), module.offset)
    return macros


def catalog_values(output, source, calls):
    inputs = ", ".join(sorted({f"{module.path} ({name})" for _, module, name in calls}))
    if output.returncode != 1:
        raise RuntimeError(f"rustc returned {output.returncode} reading {inputs}; expected tagged catalog errors")
    values = {}
    count = len(calls)
    summary = f"aborting due to {count} previous error" + ("s" if count != 1 else "")
    for line in output.stderr.splitlines():
        try:
            diagnostic = json.loads(line)
            if diagnostic["$message_type"] != "diagnostic":
                raise ValueError("unexpected rustc JSON record")
            if diagnostic["level"] != "error":
                continue
            message = diagnostic["message"]
            spans = diagnostic["spans"]
            if not isinstance(message, str) or not isinstance(spans, list):
                raise ValueError("malformed rustc diagnostic")
        except (ValueError, KeyError, TypeError) as error:
            raise RuntimeError(f"unreadable rustc diagnostic for {inputs}") from error
        if message == summary and not spans and diagnostic.get("code") is None:
            continue  # rustc's final count of the intentional errors
        tagged = re.fullmatch(rf"{TAG}([0-9]+):(.*)", message, re.S)
        if tagged:
            index = int(tagged[1])
            if index >= count:
                raise RuntimeError(f"unexpected catalog tag {index} for {inputs}")
            _, module, name = calls[index]
            if index in values:
                raise RuntimeError(f"{module.path}: duplicate catalog diagnostic for {name}")
            values[index] = tagged[2]
            continue
        for span in spans:
            line_number = span["line_start"]
            for chunk, (_, module, name) in zip(source, calls):
                line_number -= chunk.count("\n") + 1
                if line_number <= 0:
                    raise RuntimeError(f"{module.path}: cannot expand {name}: {message}")
        raise RuntimeError(f"rustc failed reading {inputs}: {message}")
    for index, (_, module, name) in enumerate(calls):
        if index not in values:
            raise RuntimeError(f"{module.path}: missing catalog diagnostic for {name}")
    return values


def expand_item_catalogs(targets):
    source, calls = [], []
    requests, destinations = {}, []
    for target in targets:
        macros = catalog_definitions(target)
        if not macros:
            continue
        names = {name for _, name in macros}
        for parent in sorted(target.modules, key=lambda m: len(m.name), reverse=True):
            for use in re.finditer(r"#\s*\[\s*macro_use\s*\]\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+(\w+)", parent.surface):
                child = (*parent.name, use[1])
                for (scope, name), origin in list(macros.items()):
                    if scope == child:
                        macros[parent.name, name] = origin
        for module in target.modules:
            for call in INVOCATION.finditer(module.surface):
                if call[1] not in names:
                    continue
                arms = next((macros[module.name[:n], call[1]] for n in range(len(module.name), -1, -1)
                             if (module.name[:n], call[1]) in macros), None)
                if arms is None:
                    continue
                end = after_balanced(module.syntax, call.end(), DELIMITERS[call[2]], call[2])
                args = module.body[call.end()-1:end]
                # A shared module can occur in several Cargo targets and both views of the defining library.
                request = module.path, call.start() + module.offset, arms, args
                index = requests.setdefault(request, len(calls))
                destinations.append((target, module, index))
                if index < len(calls):
                    continue
                quoted = " ".join(f'{matcher} => {{ compile_error!(concat!("{TAG}{index}:", stringify!({body}))); }};'
                                  for matcher, body in arms)
                terminator = "" if call[2] == "{" else ";"
                source.append(f"macro_rules! emit_{index} {{ {quoted} }}\nemit_{index}!{args}{terminator}")
                calls.append((target, module, call[1]))
    if not calls:
        return 0.0
    # Compile all matchers together. Every expansion is an error; no item body can be evaluated or emitted.
    started = perf_counter()
    output = run_compiler(["rustc", "--edition=2024", "--crate-type=lib", "--emit=metadata", "-o", os.devnull,
                           "--error-format=json", "-"], input="\n".join(source), text=True, capture_output=True)
    compiler_seconds = perf_counter() - started
    values = catalog_values(output, source, calls)
    for target, module, index in destinations:
        code = mask_tokens(values[index]) if target.include_tests else production_source(values[index])
        target.modules.append(Module(module.path, module.name, code, mask_tokens(code, literals=True)))
    return compiler_seconds
