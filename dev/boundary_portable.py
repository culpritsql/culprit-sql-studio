"""Portable profile ownership, static declarations and production use sites."""
import re

from boundary_cargo import MODEL_PACKAGE, resolved_dependency_entries
from boundary_rust import (
    BRACES, DECL, INHERENT_IMPL, PATH, TYPE_ALIAS, TYPE_GROUPS, USE, RustNames, after_balanced,
    alias_type, comma_separated, containing_block, import_paths, location, mask_tokens,
    module_item_surface, path_parts, type_boundary,
)


# Direct record, callback and accessor types on the Profile. Concrete aliases are followed below.
PROFILE_SURFACE_TYPES = {
    "Ability", "AdviceFragment", "AdviceFragmentSet", "AdviceRelation", "AdviceSql", "AdviceSyntax", "CatalogKey", "CheckWords", "CleanupEvidence", "Connect", "ConnectionChurnSpec",
    "ConnectionSecuritySpec", "ConstraintValidation", "CounterStartOverride", "CoverageInput", "DateCastIndexUse",
    "Dialect", "EngineAbilities", "EngineId", "DatabaseProduct",
    "EvidencePresentation", "Fix", "FileKind", "IndexState", "IndexStep", "IndexWriteAccounting", "LockHistory",
    "LeadingWildcardAdvice", "MeasurementScope", "Message", "NonSargableAdviceInput", "OnlineIndexDdlKind",
    "ParallelCatalogSettings", "ParallelWorkerRows", "ParallelWorkerUnit", "PartitionTail", "PlanSpillAdvice", "PlanTextSyntax",
    "StatisticsAdviceFn", "StatisticsAdviceInput", "ValidateSessionGeneration", "AllowsRedirectTarget", "BlockingLockKind", "ClassifiedLockKind",
    "QueryLogDecoder", "GeneratedColumnClauses",
    "PlanCatalogNumbers", "PlanCoverageWording", "PlanFlavorLabel", "PlanQueryWork", "QueryFamilyGrouping", "Refusal",
    "ReplicaLagKind", "Result", "SequenceAllocationAdvice", "SessionAction", "SessionActivity", "SessionIdFormat", "SettingChange", "SettingValue",
    "SignalRule", "SignalScope", "StatementMetrics", "StorageFileGrouping", "UnstableQueryGuidance", "UuidStorage", "WaitScope",
    "WaitSampling",
}

PROFILE_MODULE = ("profile",)
PROFILE_RECORDS = {
    (*PROFILE_MODULE, name) for name in (
        "Profile", "ConnectionProfile", "PlanProfile", "XmlPlanRedaction", "CatalogProfile", "CapabilityProfile", "ReportingProfile",
        "MonitoringProfile",
        "ConnectValues", "FileConnection", "EvidenceValues", "TlsValues", "TlsModeValues", "StatementMetricValues", "RefusalKeys",
        "ConnectionAuthentication", "ConnectionDisplay", "NativeReadingPresentation",
        "CloudDiscovery", "AzureDiscovery", "FlexibleServerDiscovery",
        "ConstraintGuidance", "ConstraintContext",
    )
} | {
    ("dialect", "grammar", name) for name in (
        "GrammarProfile", "ReadSafetyProfile", "CompilationDirective", "SqlMode", "MaintenanceGrammar",
        "CreateIndexGrammar", "ImplicitStatementBoundary",
    )
} | {("products", "ProductDescriptor"), ("presentation", "TextSpec"), ("plan_policy", "PlanPolicy")}
PROFILE_PORTABLE_INPUTS = {"ServerPolicyInput", "PlanCostInput", "ConnectionSignalInput", "WaitPolicyPeriod", "TypeParameters"}
PROFILE_SURFACE_TYPES |= PROFILE_PORTABLE_INPUTS | {identity[-1] for identity in PROFILE_RECORDS if identity[-1] != "Profile"} | {
    "Capability", "Platform", "PlanningStep", "ReadUnit", "RunEnd", "StatisticsFreshness", "WriteLog", "WriteRows",
    "IdentifierQuote", "PredicateCase", "DashCommentRule", "HashLineComment", "LineCommentEnd", "SettingTextLiteral", "PreviewLimit", "Backslash",
    "DollarQuote", "UnicodeQuotes", "DoubleQuote", "SqlToken", "MaintenanceKind", "HistogramStrategy", "IndexVisibility", "LineCommentKind",
    "ImplicitBoundaryException", "JsonKeyRole", "PropKeyRole", "RedactCutClause", "OwnSyntax", "SyntaxToken", "SyntaxPart", "ReadSyntax", "CounterReturn", "TextMeasure",
    "RegularIdentifier", "IdentifierChars", "EmptyIdentifier", "EngineRefusal", "RdsTag", "FlexibleEntraSource", "AddressFormat", "AuthKind",
    "ReadStatementParameters", "FlexibleIoMetric",
}

PROFILE_STATIC_TYPES = {
    "PROFILE": "Profile", "CONNECTION": "ConnectionProfile", "PLAN": "PlanProfile", "GRAMMAR": "GrammarProfile",
    "CATALOG": "CatalogProfile", "CAPABILITIES": "CapabilityProfile", "REPORTING": "ReportingProfile",
    "READ_SAFETY": "ReadSafetyProfile", "PRODUCTS": "ProductDescriptor",
}
PROFILE_FACET_REFS = {
    "id": "&ID", "products": "PRODUCTS", "connection": "&CONNECTION", "plan": "&PLAN", "grammar": "&GRAMMAR",
    "catalog": "&CATALOG", "capabilities": "&CAPABILITIES", "reporting": "&REPORTING",
}
RECORD_CONSTRUCTION = re.compile(rf"({PATH.pattern})\s*\{{")

IMPL_PATH = rf"(?:::\s*)?{PATH.pattern}"
TRAIT_IMPL = re.compile(rf"\bimpl\s*(?:<[^{{;]*?>\s*)?({IMPL_PATH})\s+for\s+({IMPL_PATH})\b")
SIMPLE_TYPE_ALIAS = re.compile(rf"{TYPE_ALIAS.pattern}\s*=\s*({IMPL_PATH})\s*;")
PROFILE_CATALOG_MACROS = {"key", "catalog_key"}


def profile_site(root, rust, module, offset, message):
    return location(module.path.relative_to(root), rust.read(module.path).code, module.offset + offset, message)


def alias_targets(modules):
    aliases = {}
    for module in modules:
        for declaration in TYPE_ALIAS.finditer(module.surface):
            target = alias_type(module.syntax, declaration.end()).strip()
            if PATH.fullmatch(target):
                aliases[(*module.name, declaration[1])] = path_parts(target)
    return aliases


def literal_identity(names, aliases, module, path, local=None):
    identity = names.resolve(module, path_parts(path.removeprefix("::").lstrip()), local)
    seen = set()
    while identity in aliases and identity not in seen:
        seen.add(identity)
        identity = names.resolve(identity[:-1], aliases[identity])
    return identity


def attributes_before(syntax, offset):
    while prefix := re.search(r"#\s*\[([^\[\]]*)\]\s*$", syntax[:offset]):
        yield prefix[1]
        offset = prefix.start()


FIELD_FROM_REST = re.compile(r"[{,]\s*\.\.")


def structure_update(body):
    # Only `..` at the start of a field. Skip expressions inside groups, even if they contain commas.
    skip = 0
    if body.lstrip().startswith(".."):
        return True
    for token in re.finditer(r"[{\[(,]", body):
        if token.start() < skip:
            continue
        if token[0] == ",":
            if body[token.end():].lstrip().startswith(".."):
                return True
        else:
            skip = after_balanced(body, token.end(), TYPE_GROUPS[token[0]], token[0])
    return False


def profile_local_scopes(module, names):
    scopes = {}
    for use in USE.finditer(module.syntax):
        if USE.match(module.surface, use.start()):
            continue
        end = module.syntax.index(";", use.end())
        imports, _ = scopes.setdefault(containing_block(module.syntax, use.start()), ({}, {}))
        for parts, binding in import_paths(module.syntax[use.end():end]):
            if identity := names.resolve(module.name, parts):
                imports[binding] = identity
    for alias in SIMPLE_TYPE_ALIAS.finditer(module.syntax):
        if TYPE_ALIAS.match(module.surface, alias.start()):
            continue
        _, types = scopes.setdefault(containing_block(module.syntax, alias.start()), ({}, {}))
        types[alias[1]] = path_parts(alias[2].removeprefix("::").lstrip())
    return sorted(scopes.items())


def profile_local_names(module, names, scopes, offset):
    local = {}
    for (start, end), (imports, types) in scopes:
        if start <= offset < end:
            local.update(imports)
            # Simple aliases are block items and may refer to another alias declared later.
            local.update(dict.fromkeys(types))
            for _ in types:
                for name, parts in types.items():
                    local[name] = names.resolve(module.name, parts, local)
    return local


def verify_profile_literals(root, rust, modules, names, *, resolve_external=None):
    # Inspect reachable production literals without arbitrary macro expansion. Rust checks field completeness.
    # Only the listed record identities are constrained.
    aliases = alias_targets(modules)
    for module in modules:
        def reject(offset, message):
            raise RuntimeError(profile_site(root, rust, module, offset, message))

        for declaration in DECL.finditer(module.surface):
            identity = (*module.name, declaration[3])
            if declaration[2] != "struct" or identity not in PROFILE_RECORDS:
                continue
            for attribute in attributes_before(module.syntax, declaration.start()):
                for derive in re.finditer(r"\bderive\s*\(([^()]*)\)", attribute):
                    for _, spelling in comma_separated(derive[1]):
                        path = path_parts(spelling.strip())
                        resolved = names.resolve(module.name, path)
                        if path[-1] == "Default" or resolved and resolved[-2:] == ("default", "Default"):
                            reject(declaration.start(), f"{identity[-1]} may not derive Default")

        scopes = profile_local_scopes(module, names)
        self_types = []
        for implementation in TRAIT_IMPL.finditer(module.syntax):
            local = profile_local_names(module, names, scopes, implementation.start())
            identity = literal_identity(names, aliases, module.name, implementation[2], local)
            if identity not in PROFILE_RECORDS:
                continue
            trait = path_parts(implementation[1].removeprefix("::").lstrip())
            resolved = names.resolve(module.name, trait, local)
            if trait[-1] == "Default" or resolved and resolved[-2:] == ("default", "Default"):
                reject(implementation.start(), f"{identity[-1]} may not implement Default")
            if body := re.compile(r"\s*\{").match(module.syntax, implementation.end()):
                end = after_balanced(module.syntax, body.end(), BRACES, "{")
                self_types.append((body.end(), end, identity))

        for implementation in INHERENT_IMPL.finditer(module.surface):
            if (identity := literal_identity(names, aliases, module.name, implementation[1])) in PROFILE_RECORDS:
                end = after_balanced(module.syntax, implementation.end(), BRACES, "{")
                self_types.append((implementation.end(), end, identity))

        for literal in RECORD_CONSTRUCTION.finditer(module.syntax):
            path = literal[1]
            local = profile_local_names(module, names, scopes, literal.start())
            identity = literal_identity(names, aliases, module.name, path, local)
            if path == "Self":
                identity = next((identity for start, end, identity in self_types if start <= literal.start() < end), None)
            if resolve_external:
                identity = resolve_external(identity)
            if identity in PROFILE_RECORDS:
                end = after_balanced(module.syntax, literal.end(), BRACES, "{")
                if structure_update(module.syntax[literal.end():end - 1]):
                    reject(literal.start(), f"struct update on {identity[-1]} is forbidden")


def possible_profile_updates(modules, spellings):
    # Avoid indexing entire unrelated dependency crates just to reject an update. This is a
    # conservative spelling prefilter; the real check below resolves declaration identities.
    bindings = []
    for module in modules:
        for use in USE.finditer(module.syntax):
            end = module.syntax.index(";", use.end())
            bindings.extend((parts[-1], local) for parts, local in import_paths(module.syntax[use.end():end]))
        bindings.extend((path_parts(alias[2])[-1], alias[1]) for alias in SIMPLE_TYPE_ALIAS.finditer(module.syntax))
    names = set(spellings)
    while True:
        expanded = names | {local for original, local in bindings if original in names}
        if expanded == names:
            break
        names = expanded
    for module in modules:
        for literal in RECORD_CONSTRUCTION.finditer(module.syntax) if FIELD_FROM_REST.search(module.syntax) else ():
            if path_parts(literal[1])[-1] in names:
                end = after_balanced(module.syntax, literal.end(), BRACES, "{")
                if structure_update(module.syntax[literal.end():end - 1]):
                    return True
    return False


def profile_model_names(root, rust):
    crate = root / "crates/culprit-model"
    modules = [module for path, _ in rust.under(crate / "src") for module in rust.modules[path]]
    return modules, RustNames(modules, crate / "Cargo.toml")


def profile_external_glob(names):
    def resolve(path):
        target = names.resolve((), ("crate", *path[1:]))
        return {name: ("<external>", path[0], *identity)
                for name, identity in names.exports.get(target, {}).items()}
    return resolve


def profile_external_record(names, aliases, identity):
    if identity and identity[:1] == ("<external>",):
        target = identity[2:]
        if target[:1] == ("<external>",):
            return target  # A glob from Core can expose a re-export of a Model type.
        return literal_identity(names, aliases, (), "::".join(("crate", *target)))
    return identity


def verify_profile_consumers(root, rust, model_modules, model_names):
    # Core re-exports Model and consumers can also name its types directly.
    aliases = alias_targets(model_modules)
    model = root / "crates/culprit-model"
    core = root / "crates/culprit-core"
    core_modules = [module for path, _ in rust.under(core / "src") for module in rust.modules[path]]
    model_glob = profile_external_glob(model_names)
    core_names = RustNames(core_modules, core / "Cargo.toml",
                           external_glob=lambda path: model_glob(path) if path[0] == "culprit_model" else {})
    exports = {MODEL_PACKAGE: model_names, "culprit-core": core_names}
    core_aliases = alias_targets(core_modules)

    def model_record(identity):
        return profile_external_record(model_names, aliases, identity)

    spellings = {record[-1] for record in PROFILE_RECORDS}
    for owner in exports.values():
        for group in owner.exports.values():
            spellings.update(name for name, identity in group.items() if model_record(identity) in PROFILE_RECORDS)

    for (crate, _), modules in rust.target_modules.items():
        manifest = crate / "Cargo.toml"
        if crate == model or not manifest.is_file() or not possible_profile_updates(modules, spellings):
            continue
        direct = {alias.replace("-", "_"): package for _, _, alias, package, _, _ in resolved_dependency_entries(root, manifest)
                  if package in exports}
        if not direct:
            continue

        def external_glob(path):
            if owner := exports.get(direct.get(path[0])):
                return profile_external_glob(owner)(path)
            return {}

        def external_record(identity):
            if not identity or identity[:1] != ("<external>",):
                return identity
            if direct.get(identity[1]) == "culprit-core":
                identity = profile_external_record(core_names, core_aliases, identity)
                if not identity or identity[:2] != ("<external>", "culprit_model"):
                    return None
            elif direct.get(identity[1]) != MODEL_PACKAGE:
                return None
            return model_record(identity)

        names = RustNames(modules, manifest, external_glob=external_glob, extra_externals=direct)
        verify_profile_literals(root, rust, modules, names, resolve_external=external_record)


def literal_static(modules, resolve, name, record, *, product_row=False):
    kind = "(?:const|static)" if product_row else "static"
    head = re.compile(rf"\b{kind}\s+{name}\s*:\s*")
    declarations = [(module, match) for module in modules for match in head.finditer(module_item_surface(module.surface))]
    if len(declarations) != 1:
        raise RuntimeError(f"{modules[0].path}: expected one explicit typed {name} declaration")
    module, declaration = declarations[0]
    start = declaration.end()
    assignment = type_boundary(module.syntax, start, {"="})
    declared_type = module.syntax[start:assignment.start()].strip()
    if name == "PRODUCTS":
        slice_type = re.fullmatch(r"&\s*(?:'static\s*)?\[\s*(.*?)\s*\]", declared_type)
        declared_type = slice_type[1] if slice_type else ""
    identity = resolve(module, declared_type) if declared_type else None
    if not identity or identity[-1] != record or identity not in PROFILE_RECORDS:
        raise RuntimeError(f"{module.path.name}: {name} must be typed as {record} in {module.name}")
    start = assignment.end()
    expression = module.syntax[start:]
    if name == "PRODUCTS":
        literal = re.match(r"\s*&\s*\[", expression)
        opener = "["
    else:
        literal = re.match(rf"\s*{RECORD_CONSTRUCTION.pattern}", expression)
        if literal and resolve(module, literal[1]) != identity:
            literal = None
        opener = "{"
    if not literal:
        raise RuntimeError(f"{module.path.name}: {name} must start with an explicit {record} literal in {module.name}")
    end = after_balanced(module.syntax, start + literal.end(), TYPE_GROUPS[opener], opener)
    if not module.syntax[end:].lstrip().startswith(";"):
        raise RuntimeError(f"{module.path.name}: {name} must be a standalone literal in {module.name}")
    return module, module.body[start + literal.end():end - 1]


def record_initializers(body):
    fields = {}
    code = mask_tokens(body, literals=True)
    for start, field in comma_separated(code):
        colon = field.find(":")
        if colon >= 0:
            fields[field[:colon].strip()] = body[start + colon + 1:start + len(field)].strip()
    return fields


def matches_static_reference(actual, expected):
    compact = re.sub(r"\s+", "", actual)
    return compact == expected or (expected == "&ID" and compact == "&crate::ID")


def verify_owner_statics(modules, resolve):
    fields = {}
    for name, record in PROFILE_STATIC_TYPES.items():
        module, fields[name] = literal_static(modules, resolve, name, record)
        if any(macro not in PROFILE_CATALOG_MACROS
               for macro in re.findall(r"\b(\w+)\s*!\s*[({\[]", mask_tokens(fields[name], literals=True))):
            raise RuntimeError(f"{module.path}: {name} may not generate its records through macros")
        if name == "PRODUCTS":
            products_module = module
    products = []
    for start, row_code in comma_separated(mask_tokens(fields["PRODUCTS"], literals=True)):
        row = fields["PRODUCTS"][start:start + len(row_code)].strip()
        if not row:
            continue
        if re.fullmatch(r"\w+", row):
            module, declaration = literal_static(modules, resolve, row, "ProductDescriptor", product_row=True)
            if any(macro not in PROFILE_CATALOG_MACROS
                   for macro in re.findall(r"\b(\w+)\s*!\s*[({\[]", mask_tokens(declaration, literals=True))):
                raise RuntimeError(f"{module.path}: {row} may not generate a product through macros")
        elif (literal := RECORD_CONSTRUCTION.match(row)) and (identity := resolve(products_module, literal[1])) \
                and identity in PROFILE_RECORDS and identity[-1] == "ProductDescriptor":
            declaration = row[literal.end():row.rindex("}")]
        else:
            raise RuntimeError(f"{products_module.path}: PRODUCTS rows must be explicit literals or local typed rows")
        products.append(record_initializers(declaration))
    profile, connection = (record_initializers(fields[name]) for name in ("PROFILE", "CONNECTION"))
    for name, actual, expected in (("PROFILE", profile, PROFILE_FACET_REFS),
                                   ("CONNECTION", connection, {"read_safety": "&READ_SAFETY"})):
        for field, value in expected.items():
            if not matches_static_reference(actual.get(field, ""), value):
                raise RuntimeError(f"{module.path}: {name}.{field} must reference {value}")
    return profile, products


def owner_wire_tag(expression):
    literal = re.fullmatch(r'"([a-z][a-z0-9-]*)"', expression)
    return literal[1] if literal else None


def verify_owner_profile(root, rust, owner, model_modules, model_names):
    crate = root / owner.path
    rust.load_crate(crate)
    modules = rust.target_modules.get((crate, crate / "src/lib.rs"), ())
    if not any(module.name == ("profile",) for module in modules):
        raise RuntimeError(f"{owner.path}: expected an owner profile module")
    model_aliases = alias_targets(model_modules)
    model_glob = profile_external_glob(model_names)

    def model_record(identity):
        if identity and identity[:2] == ("<external>", "culprit_model"):
            return profile_external_record(model_names, model_aliases, identity)
        return None

    names = RustNames(modules, crate / "Cargo.toml",
                      external_glob=lambda path: model_glob(path) if path[0] == "culprit_model" else {})
    aliases = alias_targets(modules)

    def resolve(module, spelling):
        return model_record(literal_identity(names, aliases, module.name, spelling))

    profile, products = verify_owner_statics(modules, resolve)
    ids = []
    declaration = re.compile(r"\bpub\s+const\s+ID\s*:\s*(?:\w+\s*::\s*)*EngineId\s*=")
    initializer = re.compile(r'(?:\w+\s*::\s*)*EngineId\s*::\s*from_static\s*\(\s*("[a-z][a-z0-9-]*")\s*\)')
    for module in modules:
        for match in declaration.finditer(module_item_surface(module.surface)):
            end = module.syntax.index(";", match.end())
            value = initializer.fullmatch(module.body[match.end():end].strip())
            ids.append((module, owner_wire_tag(value[1]) if value else None))
    if [tag for _, tag in ids] != [owner.tag]:
        raise RuntimeError(f"{owner.path}: ID must declare engines.toml tag {owner.tag!r} with EngineId::from_static")
    id_module, _ = ids[0]

    def require_owner_id(module, name, reference):
        target = names.resolve(module.name, path_parts(reference.removeprefix("&").strip()))
        if target != (*id_module.name, "ID"):
            raise RuntimeError(f"{module.path}: {name}.id must reference the registered ID")

    profile_module = next(module for module in modules if module.name == ("profile",))
    require_owner_id(profile_module, "PROFILE", profile["id"])
    product_tags = tuple(owner_wire_tag(row.get("id", "")) for row in products)
    if product_tags != owner.products:
        raise RuntimeError(f"{owner.path}: ordered PRODUCTS tags {product_tags} do not match {owner.products}")
    policy_module, narrow = literal_static(modules, resolve, "PLAN_POLICY", "PlanPolicy")
    fields = record_initializers(narrow)
    for name, expected in {"id": "&ID", "plan": "&PLAN", "grammar": "&GRAMMAR", "read_safety": "&READ_SAFETY", "products": "PRODUCTS"}.items():
        if not matches_static_reference(fields.get(name, ""), expected):
            raise RuntimeError(f"{owner.path}: PLAN_POLICY.{name} must reference {expected}")
    wide = re.search(r"\b(?:PROFILE|CONNECTION|REPORTING|CAPABILITIES|CATALOG)\b", mask_tokens(narrow, literals=True))
    if wide:
        raise RuntimeError(f"{owner.path}: PLAN_POLICY must be independent of {wide[0]}")
    verify_profile_literals(root, rust, modules, names, resolve_external=model_record)
