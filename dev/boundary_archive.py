"""Archive presentations must select scoped interpreters and disclose only public projections."""
import re
from pathlib import Path

from boundary_rust import (
    BRACES, TYPE_GROUPS, PARENTHESES, PATH, USE, after_balanced, import_paths, location, mask_tokens, path_parts,
    without_doc_attributes,
)

ARCHIVE = Path("crates/culprit-workspace/src/presentation/archive.rs")
CORE = Path("crates/culprit-core/src")


def module_files(entry):
    if entry.is_file():
        yield entry
    yield from sorted(entry.with_suffix("").rglob("*.rs"))


def syntax_of(rust, path):
    return mask_tokens(without_doc_attributes(rust.read(path).code), literals=True)


def scoped_interpreters(root, rust):
    """Read the callee contract. The compiler checks the value passed for the Roster parameter."""
    scoped = set()
    for path in module_files(root / CORE / "retained_synthesis/collected_resources.rs"):
        syntax = syntax_of(rust, path)
        for function in re.finditer(r"\bpub\s+fn\s+(\w+)\s*\(", syntax):
            end = after_balanced(syntax, function.end(), PARENTHESES, "(")
            if re.search(r"&\s*(?:'\w+\s+)?(?:\w+\s*::\s*)*Roster\b", syntax[function.end():end - 1]):
                scoped.add(function[1])

    # The native_analyses! catalog generates a scoped wrapper for each 'admitted' entry.
    for path in module_files(root / CORE / "local_capture_analysis.rs"):
        syntax = syntax_of(rust, path)
        for invocation in re.finditer(r"\bnative_analyses\s*!\s*([({\[])", syntax):
            opener = invocation[1]
            end = after_balanced(syntax, invocation.end(), TYPE_GROUPS[opener], opener)
            # A generated reader either takes the owner itself or declares a separate wrapper.
            catalog = syntax[invocation.end():end - 1]
            for reader in re.finditer(r";\s*(\w+)\s*\(", catalog):
                close = after_balanced(catalog, reader.end(), PARENTHESES, "(")
                fields = catalog[reader.end():close - 1]
                if re.search(r"\bowner\s*=\s*\w+", fields):
                    scoped.add(reader[1])
                scoped.update(re.findall(r"\badmitted\s*=\s*(\w+)", fields))
    return scoped


def resource_imports(syntax, inherited):
    """Track named imports and grouped aliases, including an alias imported from the parent."""
    modules = set(inherited)
    items = {}
    ranges = []
    for declaration in USE.finditer(syntax):
        end = syntax.index(";", declaration.end())
        ranges.append((declaration.start(), end))
        for parts, local in import_paths(syntax[declaration.end():end]):
            if parts[-1] in modules:
                modules.add(local)
            elif len(parts) >= 2 and parts[-2] in modules:
                items[local] = parts[-1]
    return modules, items, ranges


def verify_archive_presentation(root, rust):
    """Permit qualified and renamed readers only when the owner requires an admitted scope."""
    scoped = None
    parents = {"resources", "collected_resources"}
    for path in module_files(root / ARCHIVE):
        syntax = syntax_of(rust, path)
        modules, items, imports = resource_imports(syntax, parents)
        if path == root / ARCHIVE:
            parents.update(modules)
        if "*" in items:
            raise RuntimeError(f"{path.relative_to(root)} must name scoped collected resource readers explicitly")
        for token in PATH.finditer(syntax):
            if any(start <= token.start() < end for start, end in imports):
                continue
            parts = path_parts(token[0])
            if len(parts) > 1 and parts[-2] in modules:
                reader = parts[-1]
            elif len(parts) == 1 and parts[0] in items:
                reader = items[parts[0]]
            else:
                continue
            if scoped is None:
                scoped = scoped_interpreters(root, rust)
            if reader not in scoped:
                message = f"calls resources::{reader} without Roster admission"
                raise RuntimeError(location(path.relative_to(root), syntax, token.start(), message))


def verify_archive_http(root, rust):
    """Validate all archive POST routes, including owner admission and projection."""
    archive_lib = root / "crates/culprit-archive-web/src/lib.rs"
    if archive_lib.is_file():
        code = without_doc_attributes(rust.read(archive_lib).code)
        if "fn dispatch_api" in code:
            syntax = mask_tokens(code, literals=True)
            arms = {}
            for route in re.finditer(r'\(\s*"POST"\s*,\s*"(/api/archive/[a-z-]+)"\s*\)\s*=>\s*\{', code):
                # verify the match pattern itself isn't commented out (opening brace exists at same offset in syntax)
                if syntax[route.end() - 1] != "{":
                    continue
                end = after_balanced(syntax, route.end(), BRACES, "{")
                arms[route[1]] = syntax[route.end():end - 1]
            expected_routes = {
                "/api/archive/fleet",
                "/api/archive/resources",
                "/api/archive/incident",
                "/api/archive/window",
                "/api/archive/artifacts",
            }
            missing = sorted(expected_routes - arms.keys())
            if missing:
                raise RuntimeError(f"crates/culprit-archive-web/src/lib.rs missing archive POST route guard(s): {missing}")
            for endpoint, arm in sorted(arms.items()):
                if not re.search(r"\.validate\s*\(\s*\)", arm):
                    raise RuntimeError(f"crates/culprit-archive-web/src/lib.rs {endpoint} must call .validate() on its request")
                if not re.search(r"\bself\.roster\b", arm):
                    raise RuntimeError(f"crates/culprit-archive-web/src/lib.rs {endpoint} must enforce self.roster admission")
            for endpoint in ("/api/archive/incident", "/api/archive/window"):
                arm = arms[endpoint]
                if not re.search(r"\bdisclosure::incident_report\s*\(", arm):
                    raise RuntimeError(f"crates/culprit-archive-web/src/lib.rs {endpoint} must redact via disclosure::incident_report")
                if not (
                    re.search(r"\bpresent_json_for_owners\s*\(", arm)
                    and re.search(r"\bAdviceDisclosure::Redacted\b", arm)
                ):
                    raise RuntimeError(
                        f"crates/culprit-archive-web/src/lib.rs {endpoint} must serialize via present_json_for_owners with AdviceDisclosure::Redacted"
                    )
            artifacts_arm = arms["/api/archive/artifacts"]
            if not (
                re.search(r"\bdisclosure::artifact_plans\s*\(", artifacts_arm)
                and re.search(r"\bself\.respond_with_plans\s*\(", artifacts_arm)
            ):
                raise RuntimeError(
                    "crates/culprit-archive-web/src/lib.rs /api/archive/artifacts must redact via disclosure::artifact_plans and respond_with_plans"
                )
