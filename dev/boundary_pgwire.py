"""Keep shared PostgreSQL transport neutral and provider code confined to driver duties."""
from pathlib import Path
import re

from boundary_rust import PARENTHESES, RUST_TOKENS, after_balanced, mask_tokens, without_doc_attributes


WIRE = (Path("crates/culprit-pgwire"), Path("crates/culprit-pgwire-host"))
PROVIDERS = tuple(Path("crates/engines") / engine / "provider" for engine in ("postgres", "yugabyte"))

# Dynamic session setup, transaction control, cursor operations and preparation are driver work.
# A single result-free advisory-lock cleanup call also belongs to the wire session.
CLEANUP = "SELECT pg_catalog.pg_advisory_unlock_all()"
CURSOR_STARTS = {"select", "values"}
NATIVE_SQL = re.compile(
    r"(?<![.\w])(?:select|show|explain|values|insert|delete|update|merge|create|alter|drop|truncate|"
    r"grant|revoke|vacuum|analyze|call|copy|where|join|union|order\s+by|group\s+by)\b(?=[\s(]|$)"
    r"|\b(?:pg_catalog|information_schema)\s*\.|\bpg_(?:stat\w*|class|settings|database|locks|extension)\b",
    re.I,
)
EXTERNAL_BODY = re.compile(r"\binclude(?:_str|_bytes)?\s*!")
CONCAT = re.compile(r"\bconcat\s*!\s*\(")
WIRE_IDENTITY = re.compile(
    r"\b(?:culprit_(?:postgres|yugabyte)\w*|engine_ids|postgres(?:ql)?|yugabyte(?:db)?|ysql|"
    r"hypopg\w*|yb_\w*)\b|\bEngineId\s*::\s*(?:from_static|parse|new)\b", re.I
)
WIRE_LABEL = re.compile(r"\b(?:postgres(?:ql)?|yugabyte(?:db)?|ysql|hypopg\w*|yb_\w*)\b|/\*\+", re.I)
# Generic transport walks fields by dynamic position. The result of EXPLAIN is a
# common wire shape. A named native read field must be selected by Knowledge.
COLUMN_READ = re.compile(
    r"\.\s*(?:value|text|text_at|string|unsigned_text|flag|list|number|get|try_get)"
    r"(?:\s*::\s*<[^;()]*>)?\s*\(\s*(?:r\#*)?(?:\"|\d)"
)
NATIVE_DECODER = re.compile(
    r"\b(?:serde_json|FromSql)\b|\bjson\s*!|\bfn\s+(?:decode(?:_(?!plan\b)\w+)?|"
    r"(?:grade|interpret|classify)(?:_\w+)?|(?:parse|map)_row)\b"
    r"|\.\s*(?:value|text|text_at|string|unsigned_text|flag|list|number|try_get)\s*(?:::|\()"
)
DIRECT_READ = re.compile(
    r"(?:\.\s*|\bQueryRead\s*::\s*)(?:query(?:_one|_opt|_bounded|_raw|_array(?:_rows)?)?|simple_query)\s*\("
)


def literals(code):
    for token in RUST_TOKENS.finditer(code):
        value = token[0]
        if '"' in value and not value.startswith(("'", "b'")):
            yield token.start(), value.partition('"')[2].rpartition('"')[0]


def statement_literals(code, syntax):
    yield from literals(code)
    for match in CONCAT.finditer(syntax):
        end = after_balanced(syntax, match.end(), PARENTHESES, "(")
        yield match.start(), "".join(text for _, text in literals(code[match.end():end]))


def verify_source(path, code, shared):
    def reject(offset, message):
        line = code.count("\n", 0, offset) + 1
        raise RuntimeError(f"{path.as_posix()}:{line}: {message}")

    code = without_doc_attributes(code)
    syntax = mask_tokens(code, literals=True)
    if match := EXTERNAL_BODY.search(syntax):
        reject(match.start(), "bind declared reads and safety inputs instead of including files in the driver")
    if shared:
        if match := WIRE_IDENTITY.search(syntax):
            reject(match.start(), "pgwire must receive its engine from the admitted wire policy")
    else:
        if match := NATIVE_DECODER.search(syntax):
            reject(match.start(), "native decoding and interpretation belong to Knowledge")
        if match := DIRECT_READ.search(syntax):
            reject(match.start(), "the provider must dispatch a declared Knowledge read")

    for match in COLUMN_READ.finditer(code):
        if syntax[match.start()] != ".":
            continue
        if shared and path.name == "generic.rs" and code.startswith('.text("QUERY PLAN")', match.start()):
            continue
        reject(match.start(), "native result column selection belongs to Knowledge")

    for offset, text in statement_literals(code, syntax):
        if shared and WIRE_LABEL.search(text):
            reject(offset, "engine-specific labels, extensions and hints belong to the selected owner")
        if shared and path.name == "trust.rs" and text == CLEANUP:
            continue
        if shared and path.name == "executor.rs" and text in CURSOR_STARTS:
            continue
        if NATIVE_SQL.search(re.sub(r"\\[nrt]", " ", text)):
            reject(offset, "native SQL belongs to a Knowledge declaration")


def verify_pgwire_drivers(root, rust):
    for relative in WIRE + PROVIDERS:
        package = root / relative
        if not (package / "src/lib.rs").is_file():
            continue
        rust.load_crate(package)
        # Follow actual Cargo modules, including #[path] outside the usual source directory.
        paths = {module.path for (owner, _), modules in rust.target_modules.items()
                 if owner == package for module in modules}
        if not paths:
            paths = {path for path, _ in rust.under(package)}
        for path in sorted(paths):
            verify_source(path.relative_to(root), rust.read(path).code, relative in WIRE)
