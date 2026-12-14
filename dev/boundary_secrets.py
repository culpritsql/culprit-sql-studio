"""Find credential owners in Cargo targets, including runnable examples, before inspecting their traits."""
from collections import defaultdict
from functools import partial
from time import perf_counter
import re
import tomllib

from boundary_secret_macros import expand_item_catalogs
from boundary_secret_types import (
    PRELUDE, SYMBOL, Definition, InferredWrappers, Storage, Type, TypeScope, arguments, generic_header,
    matches, parameters, split_top_level, variable,
)
from boundary_rust import (
    BRACES, PARENTHESES, PATH, Module, RustNames, RustSources, after_balanced, comma_separated, containing_block, import_paths, mask_tokens, module_surface, path_parts,
)

# Names with unambiguous credential semantics in Culprit. "token" alone also names fencing and pagination values.
CREDENTIAL_FIELDS = frozenset({
    "password", "primary_password", "access_token", "refresh_token", "session_token", "device_code",
    "access_key_id", "secret_access_key", "secret_key", "sas", "webhook_url", "client_secret", "routing_key",
    "connection_string", "api_key", "private_key", "bearer_token", "sas_token",
})
FORBIDDEN_TRAITS = {"Debug", "Display", "Serialize"}
# Each layer can retain a live session after erasing the driver's concrete type.
NATIVE_CAPTURE_INTERFACES = {
    "culprit_read": ("NativeFrozenCapture", "NativePagedCapture", "ObservationReader"),
    "culprit_protocol": ("CaptureSource",),
}
GRAPH_LIMIT = "The secret holder graph follows native capture handles. Other trait objects, procedural macros and include! are outside its scope."
ACCESS_METHODS = ("expose_secret", "copy_secret")
ACCESS_NAME = "(?:" + "|".join(ACCESS_METHODS) + ")"
# Include function-item uses such as option.map(Secret::copy_secret), as well as direct calls.
ACCESS_USE = re.compile(rf"\bfn\s+(?:r#)?{ACCESS_NAME}\b|::\s*(?:r#)?(?P<item>{ACCESS_NAME})\b"
                        rf"|\b(?:r#)?(?P<call>{ACCESS_NAME})\s*(?=\()")
# Per package (expose_secret, copy_secret). Every unlisted or new package starts at zero.
ACCESS_CEILINGS = {
    "culprit-app": (1, 0),
    "culprit-auth": (0, 5),
    "culprit-auth-aws": (3, 0),
    "culprit-auth-azure": (7, 5),
    "culprit-blob-azure": (4, 1),
    "culprit-blob-s3": (7, 1),
    "culprit-cli": (1, 1),
    "culprit-clickhouse-provider": (2, 0),
    "culprit-protocol": (0, 2),
    "culprit-workspace": (16, 5),
    "culprit-mssql-provider": (3, 0),
    "culprit-mysql-provider": (4, 0),
    "culprit-notify": (1, 3),
    "culprit-notify-github": (2, 0),
    "culprit-notify-pagerduty": (1, 0),
    "culprit-notify-webhook": (1, 0),
    "culprit-pgwire": (0, 0),
    "culprit-pgwire-host": (3, 0),
    "culprit-postgres-provider": (0, 0),
    "culprit-store-adx": (8, 0),
    "culprit-store-clickhouse": (3, 0),
}
INPUTS = {
    ("culprit-protocol", "ConnectionSpec", "password"): "Secret",
    ("culprit-protocol", "ConnectionSpec", "token"): "Secret",
    ("culprit-workspace", "NewConnection", "password"): "Secret",
    ("culprit-workspace", "NewConnection", "input"): "Secret",
    # These three configurations keep a driver-owned password between dials.
    ("culprit-pgwire-host", "Connector", "config"): ("tokio_postgres", "Config"),
    ("culprit-mssql-provider", "Pool", "config"): ("tiberius", "Config"),
    ("culprit-mysql-provider", "Connector", "base"): ("mysql_async", "OptsBuilder"),
}
RECORD = re.compile(r"\b(enum|struct|union)\s+(\w+)\s*(?:<[^;{]*?>\s*)?(?:where\b[^{;]*\s*)?([({])")
STATIC = re.compile(r"\bstatic\s+(?:mut\s+)?(\w+)\s*:\s*([^={}]+)=")
ALIAS = re.compile(r"\btype\s+(\w+)\s*")
IMPL = re.compile(rf"\bimpl\s*(?:<[^;{{}}]*?>\s*)?(?:::)?({PATH.pattern})\s+for\s+(?:::)?({PATH.pattern})")
PREFIX = re.compile(r"\s*(?:#\[[^\]]*\]\s*)*(?:pub(?:\([^)]*\))?\s+)?")
EXAMPLE_INPUT = re.compile(r'\b(?:std\s*::\s*)?env\s*::\s*var\s*\(\s*"CULPRIT_(?:MSSQL_ADO|PG_URL|MYSQL_URL)"\s*\)')


def fields(kind, opener, body, site):
    """Yield the actual field name (if any) and type, including every field of a named enum variant."""
    for offset, masked in comma_separated(body.replace("->", "  ")):
        member = body[offset:offset+len(masked)]
        rest = member[PREFIX.match(member).end():].strip()
        if opener == "(":
            yield None, rest
        elif kind in {"struct", "union"}:
            if named := re.match(r"(?:r#)?(\w+)\s*:\s*(.*)", rest, re.S):
                yield named[1], named[2]
        elif variant := re.match(r"(?:r#)?\w+\s*([({])", rest):
            delimiter = BRACES if variant[1] == "{" else PARENTHESES
            try:
                end = after_balanced(rest, variant.end(), delimiter, variant[1]) - 1
            except RuntimeError as error:
                raise RuntimeError(f"{site}: invalid variant {rest!r}") from error
            yield from fields("struct", variant[1], rest[variant.end():end], site)


def type_aliases_in(module):
    # A semicolon inside an array length is part of the type.
    for alias in ALIAS.finditer(module.surface):
        tail = module.surface[alias.end():]
        _, rest = generic_header(tail)
        if not rest.startswith("="):
            continue
        start = len(module.surface) - len(rest) + 1
        depth = 0
        for end in re.compile(r"[\[\];]").finditer(module.surface, start):
            if end[0] == ";" and not depth:
                yield alias, module.surface[start:end.start()]
                break
            depth += (end[0] == "[") - (end[0] == "]")
        else:
            raise RuntimeError(f"{module.path}: unterminated type alias {alias[1]}")


class Target:
    def __init__(self, crate, path, modules, *, include_tests=False):
        self.path = path
        self.include_tests = include_tests
        self.modules = list(modules)
        manifest = crate / "Cargo.toml"
        spec = tomllib.loads(manifest.read_text())
        self.package = spec["package"]["name"]
        lib = spec.get("lib", {})
        self.library = lib.get("name", self.package.replace("-", "_"))
        self.is_library = path == crate / lib.get("path", "src/lib.rs")
        self.names = None
        self.manifest = manifest
        self.is_example = path.is_relative_to(crate / "examples") or any(
            row.get("path") and crate / row["path"] == path for row in spec.get("example", []))
        tables = [spec, *spec.get("target", {}).values()]
        self.dependencies = {name.replace("-", "_"): package.replace("-", "_")
                             for table in tables for section in ("dependencies", "dev-dependencies", "build-dependencies")
                             for name, entry in table.get(section, {}).items()
                             for package in [entry.get("package", name) if isinstance(entry, dict) else name]}
        self.dependencies[self.library] = self.library

    def load_names(self, libraries, active=frozenset()):
        if self.names is not None:
            return self.names
        if self.path in active:
            raise RuntimeError(f"{self.path}: cyclic external glob imports while resolving credential holders")

        def exported(parts):
            package = self.dependencies.get(parts[0], parts[0])
            if package == "zeroize" and len(parts) == 1:
                return {"Zeroizing": ("<external>", "zeroize", "Zeroizing")}
            library = libraries.get(package)
            if library is None:
                return {}
            names = library.load_names(libraries, active | {self.path})
            return {name: binding if binding[0] == "<external>" else ("<external>", package, *binding)
                    for name, binding in names.exports.get(names.resolve((), ("crate", *parts[1:])), {}).items()}

        try:
            self.names = RustNames(self.modules, self.manifest, types_only=True, external_glob=exported,
                                   extra_externals=self.dependencies, expanded_items=True)
        except RuntimeError as error:
            raise RuntimeError(f"{self.path}: {error}") from error
        return self.names

    def resolve(self, module, parts, libraries):
        """Follow local imports and workspace library re-exports to the actual declaring target."""
        target = self
        seen = set()
        while (target, parts) not in seen:
            seen.add((target, parts))
            resolved = target.names.resolve(module, parts)
            if resolved and resolved[0] != "<external>":
                return (target.path, *resolved)
            if resolved is None:
                if len(parts) == 1 and parts[0] in PRELUDE:
                    return ("<external>", *parts)
                return None
            external = resolved[1:]
            name = target.dependencies.get(external[0], external[0])
            if name not in libraries:
                return ("<external>", name, *external[1:])
            target, module, parts = libraries[name], (), ("crate", *external[1:])
        return None


def verify_example_inputs(module, resolve, secret):
    # Check literal inputs used by the native examples. This does not track arbitrary environment names,
    # helper functions, or an exposed value previously assigned to a different variable.
    for read in EXAMPLE_INPUT.finditer(module.body):
        if not module.syntax[read.start():read.start()+3].strip():
            continue
        mapped = re.match(rf"\s*\.\s*map\s*\(\s*({PATH.pattern})\s*\)", module.syntax[read.end():])
        constructed = re.search(rf"({PATH.pattern})\s*\(\s*$", module.syntax[:read.start()])
        for constructor in (mapped, constructed):
            if constructor:
                *owner, method = path_parts(constructor[1])
                if owner and method in {"from", "new"} and resolve(tuple(owner)) == secret:
                    break
        else:
            raise RuntimeError(f"{module.path}: native connection environment input requires Secret")


def declares_wiping_drop(impl, trait, module):
    if trait[-1] == "ZeroizeOnDrop":
        return True
    if trait[-1] != "Drop":
        return False
    start = module.surface.index("{", impl.end()) + 1
    end = after_balanced(module.syntax, start, BRACES, "{")
    return re.search(r"(?:\.|::)\s*zeroize\s*\(", module.syntax[start:end]) is not None


def secret_declaration(root, targets, libraries):
    source = root / "crates/culprit-model/src/secret.rs"
    declarations = []
    for target in targets:
        if target.package != "culprit-model" or not target.is_library:
            continue
        for module in target.modules:
            if module.path != source:
                continue
            match = re.search(rf"\bstruct\s+Secret\b[^;{{}}]*\(\s*({PATH.pattern})\s*<\s*T\s*>\s*\)\s*;", module.surface)
            if match and target.resolve(module.name, path_parts(match[1]), libraries) == ("<external>", "zeroize", "Zeroizing"):
                declarations.append((target.path, *module.name, "Secret"))
    if len(declarations) != 1:
        raise RuntimeError(f"{source}: expected the production Secret newtype over Zeroizing<T>")
    return declarations[0]


def secret_manifests(root):
    yield from sorted((root / "crates").rglob("Cargo.toml"))
    desktop = root / "app/src-tauri/Cargo.toml"
    if desktop.exists():
        yield desktop


def secret_access_ceilings(root, rust, location):
    # Each physical site counts once per package, even when multiple targets import the same module.
    # The production reader masks comments, literals and test-only items and includes runnable examples.
    root = root.resolve()
    packages = {}
    for manifest in secret_manifests(root):
        package = tomllib.loads(manifest.read_text()).get("package", {}).get("name")
        if not package:
            if rust.strict:
                raise RuntimeError(f"{manifest}: missing package name for secret access ceilings. {GRAPH_LIMIT}")
            continue
        rust.load_crate(manifest.parent)
        packages[manifest.parent] = package
    missing = ACCESS_CEILINGS.keys() - set(packages.values())
    if rust.strict and missing:
        raise RuntimeError(f"missing production crates for secret access ceilings: {sorted(missing)}. {GRAPH_LIMIT}")
    files = defaultdict(set)
    for (crate, _), modules in rust.target_modules.items():
        files[crate].update(m.path for m in modules)
    for crate, package in sorted(packages.items()):
        sites = {method: [] for method in ACCESS_METHODS}
        workspace_redaction_key = []
        for path in sorted(files[crate]):
            body = rust.read(path).code
            if not any(method in body for method in ACCESS_METHODS):
                continue
            for use in ACCESS_USE.finditer(mask_tokens(body, literals=True)):
                method = use["call"] or use["item"]
                if method:
                    relative = path.relative_to(root)
                    site = location(relative, body, use.start(), method)
                    if method == "expose_secret" and relative.as_posix() == "crates/culprit-workspace/src/redaction_ingress.rs":
                        workspace_redaction_key.append(site)
                    else:
                        sites[method].append(site)
        if package == "culprit-workspace":
            # The ingress key owner decodes its stored secret once into the HMAC context.
            yield "redaction key expose_secret", package, 1, workspace_redaction_key
        for method, ceiling in zip(ACCESS_METHODS, ACCESS_CEILINGS.get(package, (0, 0)), strict=True):
            yield method, package, ceiling, sites[method]


def verify_secret_holders(root, rust, report=None):
    """Rust rejects ordinary derives that need Debug, Display, Serialize or Clone on a stored Secret.
    The graph checks manual implementations and derives on reachable holders. Reading or copying the
    protected value uses expose_secret or copy_secret, which have separate production ceilings per crate.
    Erased native capture handles retain the same protection as their concrete session owners.
    """
    if rust.strict:
        try:
            return secret_holders(root, rust, report)
        except (RuntimeError, OSError) as error:
            raise RuntimeError(f"{error}\n{GRAPH_LIMIT}") from error


def scoped_imports(module, offset, resolve):
    start, end = containing_block(module.syntax, offset)
    imports = {}
    while start:
        body = module.syntax[start:end-1]
        for use in re.finditer(r"\buse\s+", module_surface(body)):
            for parts, alias in import_paths(body[use.end():body.index(";", use.end())]):
                imports.setdefault(alias, parts)
        start, end = containing_block(module.syntax, start - 1)

    def lookup(parts):
        binding = imports.get(parts[0])
        return resolve((*binding, *parts[1:]) if binding else parts)
    return lookup

def check_secret_trait_impls(core, secret):
    """Rust coherence ties trait impls on Secret to its defining library, even inside functions or unit tests."""
    names = core.names
    aliases = {}
    for module in core.modules:
        for alias, rhs in type_aliases_in(module):
            if base := PATH.match(rhs.strip()):
                aliases[(*module.name, alias[1])] = names.resolve(module.name, path_parts(base[0]))
    owners = {secret[1:]}
    while additions := {alias for alias, base in aliases.items() if base in owners} - owners:
        owners.update(additions)
    forbidden = FORBIDDEN_TRAITS | {"Clone"}
    for module in core.modules:
        resolve = partial(names.resolve, module.name)
        for impl in IMPL.finditer(module.syntax):
            # A local use can rename the trait or the implementing type.
            lookup = resolve
            if not module.surface.startswith("impl", impl.start()):
                lookup = scoped_imports(module, impl.start(), resolve)
            owner = lookup(path_parts(impl[2]))
            if owner in owners:
                parts = path_parts(impl[1])
                trait = lookup(parts) or parts
                if trait[-1] in forbidden:
                    raise RuntimeError(f"{module.path}: secret holder Secret implements {trait[-1]}")
        if (*module.name, "Secret") == secret[1:]:
            for record in RECORD.finditer(module.surface):
                if record[2] == "Secret":
                    for trait in derived_traits(module, record, resolve):
                        if trait[-1] in forbidden:
                            raise RuntimeError(f"{module.path}: secret holder Secret derives {trait[-1]}")


def derived_traits(module, record, resolve):
    prefix = re.split(r"[;{}]", module.surface[:record.start()])[-1]
    for derive in re.finditer(r"\bderive\s*\(([^()]*)\)", prefix):
        for path in PATH.finditer(derive[1]):
            parts = path_parts(path[0])
            yield resolve(parts) or parts


def secret_holders(root, rust, report):
    # Follow concrete field types, including containers, ordinary type aliases and resolvable imports.
    # Struct/enum fields and static storage retain owners. An automatic local or scratch-buffer return has no such slot.
    # Local item catalogs use rustc's macro_rules substitutions. This is a declaration check: include!,
    # procedural macros, runtime data flow, and undeclared strings/foreign layouts are outside its scope.
    # An unrecognized type in a field, default, alias or checked impl is an error at its source file.
    # A credential copied into a foreign driver's configuration is outside what Secret can zeroize.
    started = perf_counter()
    for manifest in secret_manifests(root):
        rust.load_crate(manifest.parent)
    targets = [Target(crate, path, modules) for (crate, path), modules in rust.target_modules.items()]
    libraries = {t.library: t for t in targets if t.is_library}
    model = libraries.get("culprit_model")
    if model is None:
        raise RuntimeError(f"{root}/crates/culprit-model/Cargo.toml: missing Secret's defining library")
    # Include test-only implementations of traits on Secret itself without adding test holders or access sites.
    model_crate = model.manifest.parent
    unit_sources = RustSources(root, strict=True, include_tests=True)
    unit_sources.load_crate(model_crate)
    all_model = Target(model_crate, model.path, unit_sources.target_modules[model_crate, model.path], include_tests=True)
    compiler_seconds = expand_item_catalogs([*targets, all_model])
    for target in targets:
        target.load_names(libraries)
    secret = secret_declaration(root, targets, libraries)
    all_model.load_names(libraries)
    check_secret_trait_impls(all_model, secret)
    local_items = {(target.path, *item): (kind, target.path)
                   for target in targets for item, kind in target.names.items.items()}
    catalog = HolderCatalog(secret, local_items)
    for crate, interfaces in NATIVE_CAPTURE_INTERFACES.items():
        if not (library := libraries.get(crate)):
            continue
        for interface in interfaces:
            owner = library.resolve((), ("crate", interface), libraries)
            if owner not in local_items or local_items[owner][0] != "trait":
                raise RuntimeError(f"{library.path}: unresolved native capture interface {interface}")
            catalog.seeds.add(owner)
    for target in targets:
        for module in target.modules:
            resolve = partial(target.resolve, module.name, libraries=libraries)
            catalog.index_associated_names(target, module, resolve)
    for target in targets:
        for module in target.modules:
            resolve = partial(target.resolve, module.name, libraries=libraries)
            catalog.index_impls(target, module, resolve)
    for target in targets:
        for module in target.modules:
            resolve = partial(target.resolve, module.name, libraries=libraries)
            catalog.index_fields(target, module, resolve)
            if target.is_example:
                verify_example_inputs(module, resolve, secret)
    holders = catalog.verify()
    if report:
        graph_seconds = perf_counter() - started - compiler_seconds
        report(f"secret holders: {len({value.name for value in holders})} declarations, {len(holders)} instantiations "
               f"(graph {graph_seconds:.3f}s, rustc {compiler_seconds:.3f}s)")
    return holders


class HolderCatalog:
    def __init__(self, secret, local_items):
        self.local_items = local_items
        self.secret = secret
        self.seeds = {secret}
        self.definitions = {}
        self.traits = []
        self.clone_impls = []
        self.slots = []
        self.credential_slots = []
        self.missing = dict(INPUTS)
        self.witnesses = defaultdict(list)
        self.projections = defaultdict(list)
        self.associated = defaultdict(set)
        self.supertraits = defaultdict(set)
        self.bounds = {}

    def index_associated_names(self, target, module, resolve):
        for trait in re.finditer(r"\btrait\s+(\w+)([^;{}]*)\{", module.surface):
            end = after_balanced(module.syntax, trait.end(), BRACES, "{")
            body = module_surface(module.syntax[trait.end():end-1])
            owner = target.path, *module.name, trait[1]
            self.associated[owner].update(alias[1] for alias in ALIAS.finditer(body))
            _, tail = generic_header(trait[2])
            if tail.startswith(":"):
                parents = re.split(r"\bwhere\b", tail[1:], maxsplit=1)[0]
                for bound in split_top_level(parents, "+"):
                    name = PATH.match(bound.lstrip(":"))
                    if name and (parent := resolve(path_parts(name[0]))):
                        self.supertraits[owner].add(parent)

    def associated_declarations(self, trait):
        """The defining trait owns the projection even through multiple inheritance paths."""
        pending, seen = [trait], set()
        while pending:
            owner = pending.pop()
            if owner in seen:
                continue
            seen.add(owner)
            pending.extend(self.supertraits.get(owner, ()))
            for member in self.associated.get(owner, ()):
                yield owner, member

    def scope(self, path, resolve, header, owner=None):
        generic, tail = generic_header(header)
        params = list(parameters(generic))
        bounds = {p.name: list(p.bounds) for p in params}
        if where := re.match(r"where\s+", tail):
            for constraint in arguments(tail[where.end():]):
                name, _, traits = constraint.partition(":")
                if name.strip() in bounds:
                    bounds[name.strip()].extend(split_top_level(traits, "+"))
        projections, constraints = {}, {}
        for param, paths in bounds.items():
            interfaces = []
            for bound in paths:
                name = PATH.match(bound.strip().lstrip("?"))
                if not name:
                    continue  # lifetime
                trait = resolve(path_parts(name[0]))
                if trait is None:
                    raise RuntimeError(f"{path}: unresolved Rust type bound {name[0]}")
                interfaces.append(trait)
                for declaring_trait, associated in self.associated_declarations(trait):
                    key = param, associated
                    projection = ("<associated>", declaring_trait, associated)
                    projections[key] = projection if projections.get(key, projection) == projection else None
            constraints[param] = tuple(interfaces)
        scope = TypeScope(path, resolve, bounds, owner, projections)
        for paths in bounds.values():
            for bound in paths:
                spelling = bound.strip().lstrip("?")
                if spelling and not spelling.startswith("'"):
                    scope.type(spelling)
        return scope, params, constraints

    def index_impls(self, target, module, resolve):
        for impl in IMPL.finditer(module.surface):
            trait = resolve(path_parts(impl[1]))
            owner = resolve(path_parts(impl[2]))
            if trait and owner and owner != self.secret and declares_wiping_drop(impl, trait, module):
                raise RuntimeError(f"{module.path}: {owner[-1]} declares a second zeroizing owner")
            head = module.surface[impl.start()+4:impl.start(1)]
            scope, _, _ = self.scope(module.path, resolve, head, owner)
            generic, _ = generic_header(module.surface[impl.end():])
            spelling = impl[2] + ("<" + generic + ">" if generic else "")
            if trait is None:
                raise RuntimeError(f"{module.path}: unresolved Rust trait {impl[1]}")
            value = scope.type(spelling)
            if trait[-1] == "Clone":
                self.clone_impls.append((value, module.path))
            if trait[-1] in FORBIDDEN_TRAITS:
                self.traits.append((value, module.path, f"implements {trait[-1]}"))
            if trait[0] == "<external>" or value.name[0] in {"<external>", SYMBOL}:
                continue
            self.witnesses[trait].append(value)
            start = module.surface.index("{", impl.end()) + 1
            end = after_balanced(module.syntax, start, BRACES, "{")
            body = module.syntax[start:end-1]
            members = Module(module.path, module.name, body, body)
            for alias, payload in type_aliases_in(members):
                self.projections[trait, alias[1]].append((value, scope.type(payload)))

    def definition(self, target, module, name, header, resolve, alias=False):
        owner = (target.path, *module.name, name)
        scope, params, bounds = self.scope(module.path, resolve, header, owner)
        definition = Definition(module.path, tuple((SYMBOL, p.name) for p in params),
                                tuple(scope.type(p.default) if p.default else variable(p.name) for p in params), alias=alias)
        previous = self.definitions.setdefault(owner, definition)
        if (previous.parameters, previous.defaults, previous.alias) != (definition.parameters, definition.defaults, alias):
            raise RuntimeError(f"{module.path}: incompatible declarations of {name}")
        definition = previous
        self.bounds[owner] = bounds
        return owner, scope, definition

    def index_fields(self, target, module, resolve):
        for static in STATIC.finditer(module.syntax):
            scope = TypeScope(module.path, scoped_imports(module, static.start(), resolve))
            self.slots.append((scope.type(static[2]), module.path, f"static {static[1]}"))
        for alias, payload in type_aliases_in(module):
            _, scope, definition = self.definition(target, module, alias[1], module.surface[alias.end(1):], resolve, True)
            definition.fields.append(scope.type(payload))
        for unit in re.finditer(r"\bstruct\s+(\w+)\s*;", module.surface):
            self.definition(target, module, unit[1], "", resolve)
        for record in RECORD.finditer(module.surface):
            kind, name, opener = record.groups()
            owner, scope, definition = self.definition(target, module, name, module.surface[record.end(2):record.end()-1], resolve)
            for trait in derived_traits(module, record, resolve):
                if trait[-1] == "ZeroizeOnDrop" and owner != self.secret:
                    raise RuntimeError(f"{module.path}: {name} declares a second zeroizing owner")
                if trait[-1] in FORBIDDEN_TRAITS:
                    pattern = Type(owner, tuple(Type(p) for p in definition.parameters))
                    self.traits.append((pattern, module.path, f"derives {trait[-1]}"))
            end = after_balanced(module.syntax, record.end(), BRACES if opener == "{" else PARENTHESES, opener)
            for field, payload in fields(kind, opener, module.syntax[record.end():end-1], f"{module.path}::{name}"):
                key = target.package, name, field
                expected = INPUTS.get(key) if target.is_library else None
                if isinstance(expected, tuple):
                    if resolve(path_parts(payload.strip())) != ("<external>", *expected):
                        raise RuntimeError(f"{module.path}: {key[0]}::{name}: missing production driver configuration [{field}]")
                    self.seeds.add(owner)
                    self.missing.pop(key, None)
                value = scope.type(payload)
                definition.fields.append(value)
                if owner != self.secret:
                    self.slots.append((value, module.path, f"{name}.{field or '(tuple)'}"))
                if field in CREDENTIAL_FIELDS or expected == "Secret":
                    self.credential_slots.append((key, module.path, value))

    def verify(self):
        storage = Storage(self.definitions, self.projections, self.local_items, self.associated)
        for value, path in self.clone_impls:
            if storage.canonical(value).name == self.secret:
                raise RuntimeError(f"{path}: secret holder Secret implements Clone")
        for owner, definition in self.definitions.items():
            bindings = {}
            for param, default in zip(definition.parameters, definition.defaults):
                bindings[param] = default.substitute(bindings)
            storage.register(Type(owner, tuple(bindings.values())))
        for implementations in self.witnesses.values():
            for value in implementations:
                storage.register(value)
        for value, _, _ in self.traits + self.slots:
            storage.register(value)
        for key, path, value in self.credential_slots:
            _, name, field = key
            if storage.secret_slot(value, self.secret):
                self.missing.pop(key, None)
            elif field in CREDENTIAL_FIELDS:
                raise RuntimeError(f"{path}: {name}.{field} requires Secret")
        for (crate, name, field), expected in self.missing.items():
            kind = "Secret" if expected == "Secret" else "driver configuration"
            raise RuntimeError(f"{crate}::{name}: missing production {kind} fields [{field}]")

        holders = self.infer_holders(storage)
        raw = storage.reaching({("<external>", "zeroize", "Zeroizing")}, stop={self.secret})
        for value, path, slot in self.slots:
            if storage.complete(value) in raw:
                raise RuntimeError(f"{path}: {slot} retains Zeroizing outside Secret")
        by_declaration = defaultdict(set)
        for holder in holders:
            canonical = storage.canonical(holder)
            by_declaration[canonical.name].add(canonical)
        for pattern, path, action in self.traits:
            canonical = storage.canonical(pattern)
            if any(matches(canonical, holder) for holder in by_declaration[canonical.name]):
                raise RuntimeError(f"{path}: secret holder {pattern.name[-1]} {action}")
        return {value for value in holders if value.name in self.definitions}

    def infer_holders(self, storage):
        # Register every explicit slot and specialization before considering inferred arguments.
        storage.expand()
        patterns = [value for value, _, _ in self.traits]
        patterns.extend(value for implementations in self.witnesses.values() for value in implementations)
        holders = storage.reaching(self.seeds)
        wrappers = InferredWrappers(storage, patterns, holders)
        examined = set()
        while True:
            canonical = {storage.canonical(holder) for holder in holders}
            fresh = [holder for holder in holders - examined
                     if not wrappers.repeats(storage.canonical(holder), canonical)]
            self.infer_arguments(storage, fresh)
            if not storage.pending:
                return holders
            examined.update(holders)
            storage.expand()
            holders = storage.reaching(self.seeds)

    def infer_arguments(self, storage, holders):
        # A bounded parameter can retain a concrete implementor even where its constructor infers the type.
        for owner, bounds in self.bounds.items():
            definition = self.definitions[owner]
            for index, (_, param) in enumerate(definition.parameters):
                constraints = [t for t in bounds.get(param, ()) if t[0] != "<external>"]
                if not constraints:
                    continue
                for holder in holders:
                    if all(any(storage.matches(w, holder) for w in self.witnesses[t]) for t in constraints):
                        args = list(definition.defaults)
                        args[index] = holder
                        storage.register(Type(owner, tuple(args)))
