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


ARCHIVE_HTTP = Path("crates/culprit-archive-web/src/lib.rs")
POST_ROUTE = re.compile(r'\(\s*"POST"\s*,\s*"(/api/archive/[a-z-]+)"\s*\)\s*=>\s*\{')
ARCHIVE_ROUTES = {"fleet", "resources", "incident", "window", "window-comparison", "artifacts"}


def archive_post_routes(code):
    """Use the original string literals for paths and masked syntax for match arms and calls."""
    syntax = mask_tokens(code, literals=True)
    for route in POST_ROUTE.finditer(code):
        if syntax[route.end() - 1] != "{":
            continue
        end = after_balanced(syntax, route.end(), BRACES, "{")
        yield route[1], syntax[route.end():end - 1]


def calls_with(arm, callee, *arguments):
    """Check the actual call for required arguments, even if another call uses the same value."""
    for call in re.finditer(rf"\b{re.escape(callee)}\s*\(", arm):
        end = after_balanced(arm, call.end(), PARENTHESES, "(")
        args = arm[call.end():end - 1]
        if all(re.search(pattern, args) for pattern in arguments):
            return True
    return False


def verify_archive_route(endpoint, arm):
    location = f"{ARCHIVE_HTTP} {endpoint}"
    # A chained call can wrap before the method, independently of its arguments.
    arm = re.sub(r"\s*(::|\.)\s*", r"\1", arm)
    route = endpoint.rsplit("/", 1)[1]
    if not re.search(r"\.validate\s*\(\s*\)", arm):
        raise RuntimeError(f"{location} must call .validate() on its request")
    roster = r"&\s*self\.roster\b"
    if not re.search(r"\bself\.roster\b", arm):
        raise RuntimeError(f"{location} must enforce self.roster admission")
    if route in {"fleet", "resources"} and not calls_with(arm, "self.roster.require"):
        raise RuntimeError(f"{location} must enforce self.roster admission for each requested engine")
    if route in {"fleet", "window", "window-comparison"} and not calls_with(arm, "self.roster.admit_value"):
        raise RuntimeError(f"{location} must enforce self.roster admission on the report")

    if route in {"incident", "window"} and not calls_with(arm, "disclosure::incident_report", roster):
        raise RuntimeError(f"{location} must redact via disclosure::incident_report with the roster")
    if route in {"incident", "window", "window-comparison"}:
        if not calls_with(arm, "present_json_for_owners", roster, r"\bAdviceDisclosure::Redacted\b"):
            raise RuntimeError(f"{location} must serialize via present_json_for_owners with AdviceDisclosure::Redacted")
    if route == "artifacts":
        if not calls_with(arm, "disclosure::artifact_plans", roster) or not calls_with(arm, "self.respond_with_plans"):
            raise RuntimeError(f"{location} must redact via disclosure::artifact_plans and respond_with_plans")


def verify_archive_http(root, rust):
    """Validate all archive POST routes, including owner admission and projection."""
    archive_lib = root / ARCHIVE_HTTP
    if not archive_lib.is_file():
        return
    code = without_doc_attributes(rust.read(archive_lib).code)
    seen = set()
    for endpoint, arm in archive_post_routes(code):
        verify_archive_route(endpoint, arm)
        seen.add(endpoint)
    missing = sorted({f"/api/archive/{route}" for route in ARCHIVE_ROUTES} - seen)
    if missing:
        raise RuntimeError(f"{ARCHIVE_HTTP} missing archive POST route guard(s): {missing}")
