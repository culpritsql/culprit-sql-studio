"""A driver owns the connection. Native SQL and activity evidence belong to its declared reads."""
import re

from boundary_rust import mask_tokens, rust_string_literals, without_doc_attributes

PROVIDERS = {"mssql": "SQL Server", "mysql": "MySQL", "sqlite": "SQLite", "clickhouse": "ClickHouse"}
SQL = re.compile(
    r"(?<![\w.])(?:select|show|delete|with|values|explain|where|order\s+by|update|join|exec(?:ute)?|"
    r"group\s+by|limit|union|insert|merge|pragma|from(?!\s+replace\()|into|truncate|grant|drop|create|alter)(?=\s|\()"
    r"|\b(?:sys|performance_schema|information_schema)\s*\.|\.sql\b",
    re.I,
)
EXTERNAL_READ = re.compile(r"\binclude(?:_str|_bytes)?\s*!")
COLUMN = re.compile(
    r"\b(?:value|text|str|f64|unsigned|number|integer|boolean|[a-z_]*(?:integer|counter|text|flag|bool|"
    r"number|field|column|bytes|float)|get|try_get|string|f64_or_zero)"
    r"(?:\s*::\s*<[^;()]*>)?\s*\(\s*(?:&?\s*\w+\s*,\s*)?(?:r\#*)?(?:\"|\d)"
)
POLICY = re.compile(
    r"\b(?:Coverage|SourceOutcome|SourceState|Threshold|grade_signal|parse_showplan|"
    r"quick_xml|roxmltree)\b|\bfn\s+(?:interpret|grade|classify_row|decode_source)(?:_\w+)?\s*\("
)
CANCEL_LOOKUP = "SELECT LEFT(INFO, ?) FROM information_schema.PROCESSLIST WHERE ID = ?"
CLICKHOUSE_CANCEL = "/* culprit */ KILL QUERY WHERE query_id = '{id}'"
SQLITE_SESSION_CONTROL = frozenset({
    "BEGIN DEFERRED",
    "ROLLBACK",
    "/* culprit */ PRAGMA query_only=1",
    "/* culprit */ PRAGMA trusted_schema=OFF",
})


def session_control(engine, module, sql):
    if engine == "mysql":
        return module == "cancellation.rs" and sql == CANCEL_LOOKUP
    if engine == "clickhouse":
        # ClickHouse HTTP cancellation dispatches an owned KILL QUERY targeting the generated query_id.
        return module == "client.rs" and sql == CLICKHOUSE_CANCEL
    if engine == "sqlite":
        # Read-only file sessions enforce transaction framing and untrusted-schema pragmas in the driver.
        return module in {"read.rs", "execution.rs"} and sql in SQLITE_SESSION_CONTROL
    if engine == "mssql":
        # SQL Server accepts an integer session number, not a parameter. Identity
        # revalidation and the signal must execute in a single non-retriable batch.
        return (module == "live/actions.rs" and sql.startswith("DECLARE /* culprit */ @signalled bit=0;")
                and "KILL {id};" in sql and sql.endswith("SELECT @signalled AS signalled;")
                and len(re.findall(r"\bSELECT\b", sql, re.I)) == 2)
    return False


def verify_driver_module(engine, path, source):
    def reject(offset, message):
        line = code.count("\n", 0, offset) + 1
        raise RuntimeError(f"{path}:{line}: {PROVIDERS[engine]} {message}")

    code = without_doc_attributes(source)
    syntax = mask_tokens(code, literals=True)
    module = path.as_posix().partition("/provider/src/")[-1]
    if match := EXTERNAL_READ.search(syntax):
        reject(match.start(), "bind the declared read instead of including its source in the driver")
    if match := POLICY.search(syntax):
        reject(match.start(), "read policy belongs to Knowledge or checks")
    for match in COLUMN.finditer(code):
        if not syntax[match.start()].strip():
            continue
        if engine == "mysql" and module == "lib.rs" and code.startswith('text("explain")', match.start()):
            continue
        reject(match.start(), "native column decoding belongs to Knowledge")
    for offset, text in rust_string_literals(code):
        sql = re.sub(r"\\[nrt]", " ", text)
        if SQL.search(sql) and not session_control(engine, module, sql):
            reject(offset, "read SQL belongs to its Knowledge declaration")


# Execution-only limits are compiled by the provider. Replay still needs the declared
# data and approval ceilings, so a package graph alone cannot enforce this distinction.
# These anchors also identify the live controls used by the workspace edit experiments.
EXECUTION_LIMITS = {
    "sqlite": {"METADATA_TIMEOUT_MS"},
    "mysql": {"MAX_LIVE_QUERIES"},
    "postgres": {"MAX_LIVE_PROGRESS_QUERIES"},
    "clickhouse": {"LIVE_SQL_BYTES"},
    "mssql": {"QUERY_STORE_TIMEOUT_MS", "OPERATIONS_TIMEOUT_MS", "SNAPSHOT_RESOURCE_TIMEOUT_MS",
              "RESOURCE_COUNTER_STATEMENT_TIMEOUT_MS", "RESOURCE_COUNTER_TOTAL_TIMEOUT_MS",
              "ACTION_STATEMENT_TIMEOUT_MS", "ACTION_TOTAL_TIMEOUT_MS", "LIVE_STATEMENT_TIMEOUT_MS"},
}
DECLARED_LIMIT = re.compile(r"\b(?:const|static)\s+(?:r#)?(?P<name>[A-Z][A-Z_0-9]*)\s*:")
LIVE_LIMIT = re.compile(r"(?:\w+_)?(?:LIVE|INTERACTIVE)_(?:\w+_)?(?:QUERIES|BYTES|TIMEOUT_MS|DEADLINE_MS)"
                        r"|(?:\w+_)?PROGRESS_(?:STATEMENT|TOTAL)_TIMEOUT_MS")


def execution_constants(crate, rust):
    for path, code in rust.library_sources(crate):
        for match in DECLARED_LIMIT.finditer(mask_tokens(code, literals=True)):
            yield path, code.count("\n", 0, match.start()) + 1, match["name"]


def verify_live_execution(root, rust):
    for engine in sorted((root / "crates/engines").glob("*")):
        required = EXECUTION_LIMITS.get(engine.name, set())
        for layer in ("knowledge", "portable"):
            for path, line, name in execution_constants(engine / layer, rust):
                if name in required or LIVE_LIMIT.fullmatch(name):
                    raise RuntimeError(f"{path.relative_to(root)}:{line}: live execution limit {name} belongs in the provider")
        if rust.strict and required:
            actual = {name for _, _, name in execution_constants(engine / "provider", rust)}
            if missing := required - actual:
                raise RuntimeError(f"{engine.name} provider is missing live execution limits: {', '.join(sorted(missing))}")


def verify_driver_reads(root, rust):
    verify_live_execution(root, rust)
    for engine in PROVIDERS:
        package = root / "crates/engines" / engine / "provider"
        for path, code in rust.library_sources(package):
            verify_driver_module(engine, path.relative_to(root), code)
