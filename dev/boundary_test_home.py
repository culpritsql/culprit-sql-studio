"""Keep test binaries off the person's default workspace."""
import re

from boundary_rust import BRACES, after_balanced, blank_ranges, mask_tokens, test_only_ranges


CLI = "crates/culprit-cli/"
DEFAULT_OPEN = re.compile(r"\b(?:Workspace\s*::\s*open|Paths\s*::\s*resolve)\s*\(")
BINARY_ENV = re.compile(r'\b(?:env|option_env)\s*!\s*\(\s*"CARGO_BIN_EXE_culprit"')
BINARY_NAME = re.compile(r'\bCommand\s*::\s*new\s*\(\s*"(?:[^"]*[/\\])?culprit(?:\.exe)?"')
CLI_DISPATCH = re.compile(r"(?<![\w:.])(?:entrypoint|run)\s*\(")
QUALIFIED_DISPATCH = re.compile(r"\b(?:crate|super)\s*::\s*(?:entrypoint|run)\s*\(")
STACK_FIXTURE = re.compile(r"\bfn saved_report_small_stack_fixture\(\)\s*\{\s*require_fixture_home\(\);")
STACK_SIZE_PROBE = re.compile(
    r"\blet request = run\(Command::Checks, &out, std::sync::Arc::new\(culprit_portable_roster::builtin_roster\(\)\)\);"
    r"\s*let bytes = std::mem::size_of_val\(&request\);"
)


def verify_test_workspaces(rust):
    for path, relative in rust.files():
        rel = relative.as_posix()
        source = rust.saved(path)
        code = mask_tokens(source)
        test_path = any(part == "tests" or part.endswith("_tests") for part in relative.parts[:-1])
        test_path |= path.stem == "tests" or path.stem.endswith("_tests")
        tests = code if test_path else pieces_at(code, test_only_ranges(source))
        if not tests:
            continue
        if "Workspace" in tests or "Paths" in tests:
            check(rel, mask_tokens(tests, literals=True), DEFAULT_OPEN)
        if rel != CLI + "tests/workspace.rs" and "CARGO_BIN_EXE_culprit" in tests:
            check(rel, tests, BINARY_ENV)
        if "Command" in tests:
            check(rel, tests, BINARY_NAME)
        if rel == CLI + "src/main.rs":
            if fixture := STACK_FIXTURE.search(tests):
                brace = tests.index("{", fixture.start())
                tests = blank_ranges(tests, [(fixture.start(), after_balanced(tests, brace + 1, BRACES, "{"))])
            if size_probe := STACK_SIZE_PROBE.search(tests):
                tests = blank_ranges(tests, [size_probe.span()])
            check(rel, mask_tokens(tests, literals=True), CLI_DISPATCH)
        if rel.startswith(CLI):
            check(rel, mask_tokens(tests, literals=True), QUALIFIED_DISPATCH)


def pieces_at(source, ranges):
    if not ranges:
        return ""
    end = 0
    outside = []
    for left, right in ranges:
        outside.append((end, left))
        end = right
    outside.append((end, len(source)))
    return blank_ranges(source, outside)


def check(path, source, pattern):
    if match := pattern.search(source):
        line = source.count("\n", 0, match.start()) + 1
        raise RuntimeError(f"{path}:{line}: use the isolated test workspace launcher or Workspace::open_in")
