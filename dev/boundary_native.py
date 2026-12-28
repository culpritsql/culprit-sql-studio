"""One native dispatch entry in Core. Consumers depend on the selected policies."""
import re

from boundary_rust import (
    BRACES, PATH, RUST_FUNCTION, TYPE_ALIAS, USE, RustNames, RustSources, after_balanced, alias_type,
    blank_ranges, function_params_end, location, mask_tokens, module_surface, path_parts, return_type,
)

NATIVE_TRAIT = ("engines", "native", "NativeEngineSpec")
POLICY_DEPENDENCY = "depend on a selected policy instead of NativeEngineSpec"


def verify_native_spec_selector(root, rust, native_module):
    native_path = native_module.path
    declarations = []
    desktop = root / "app/src-tauri"
    if (desktop / "Cargo.toml").is_file():
        rust.load_crate(desktop)
    paths = {path for path, _ in rust.under(root / "crates")} | {
        path for path in rust.modules if path.is_relative_to(desktop)
    }
    for path in sorted(paths):
        body = rust.read(path).code
        if "native_spec" not in body and NATIVE_TRAIT[-1] not in body:
            continue
        syntax = mask_tokens(body, literals=True)
        if not path.is_relative_to(root / "crates/culprit-core"):
            if reference := re.search(r"\bNativeEngineSpec\b", syntax):
                raise RuntimeError(location(path.relative_to(root), syntax, reference.start(), POLICY_DEPENDENCY))
        declarations.extend(location(path.relative_to(root), syntax, decl.start(), "native_spec")
                            for decl in re.finditer(r"\bfn\s+(?:r#)?native_spec\s*\(", syntax))

    selector = re.search(
        r"\bpub\s+fn\s+native_spec\s*\(\s*(?P<owner>\w+)\s*:\s*Engine\s*,?\s*\)\s*->"
        r"\s*&\s*'static\s+dyn\s+NativeEngineSpec\s*\{",
        native_module.surface,
    )
    if not selector or len(declarations) != 1 or not declarations[0].startswith(f"{native_path.relative_to(root)}:"):
        raise RuntimeError(f"expected a single native_spec selector in Core's engines/native.rs, found {declarations}")
    end = after_balanced(native_module.syntax, selector.end(), BRACES, "{")
    # Require the admitted entry to forward directly to its adjacent crate-private ID helper.
    helper = re.match(
        r"\s*pub\(crate\)\s+fn\s+native_spec_for_id\s*\(\s*\w+\s*:\s*&\s*culprit_model::EngineId\s*,?\s*\)\s*->"
        r"\s*&\s*'static\s+dyn\s+NativeEngineSpec\s*\{",
        native_module.surface[end:],
    )
    if helper:
        forwarding = native_module.syntax[selector.end():end - 1]
        owner = re.escape(selector["owner"])
        identity = rf"{owner}\s*\.\s*id\s*\(\s*\)"
        bound = rf"let\s+(?P<local>\w+)\s*=\s*{identity}\s*;\s*native_spec_for_id\s*\(\s*&\s*(?P=local)\s*\)"
        direct = rf"native_spec_for_id\s*\(\s*&\s*{identity}\s*\)"
        if not re.fullmatch(rf"\s*(?:{bound}|{direct})\s*", forwarding):
            raise RuntimeError("native_spec must forward the admitted ID to native_spec_for_id")
        end = after_balanced(native_module.syntax, end + helper.end(), BRACES, "{")
    return native_path, selector.start(), end


def verify_policy_selectors(root, native):
    """Keep data and operations on the individual policies, including when a default is supplied."""
    header = re.search(r"\btrait\s+NativeEngineSpec\b([^{]*)\{", native.surface)
    if not header or not re.fullmatch(r"\s*(?::\s*(?:Send|Sync)(?:\s*\+\s*(?:Send|Sync))*)?\s*", header[1]):
        raise RuntimeError("expected NativeEngineSpec without inherited capabilities in engines/native.rs")
    stop = after_balanced(native.syntax, header.end(), BRACES, "{")
    body = module_surface(native.syntax[header.end():stop - 1])
    if re.search(r"\w\s*!\s*[{(\[]", body):
        raise RuntimeError("declare NativeEngineSpec selectors explicitly so their inputs are visible")
    for method in RUST_FUNCTION.finditer(body):
        end = function_params_end(body, method.end())
        result, _ = return_type(body, end)
        receiver = body[method.end():end]
        takes_only_self = re.fullmatch(r"\(\s*&\s*self\s*,?\s*\)", receiver)
        if not takes_only_self or not result.strip() or re.fullmatch(r"\s*\(\s*\)\s*", result):
            raise RuntimeError(location(
                native.path.relative_to(root), native.syntax, header.end() + method.start(),
                f"NativeEngineSpec::{method[1]} must select a policy with (&self) and a return type",
            ))


def names_native_spec(names, module, parts, items):
    return any(parts[-1] == item[-1] for item in items) or names.resolve(module.name, parts) in items


def verify_policy_consumers(root, rust, modules, names):
    """Permit registration, implementation and re-export, but no blanket dependencies in Core."""
    spellings = {name for items in names.visible.values() for name, target in items.items() if target == NATIVE_TRAIT}
    spellings.add(NATIVE_TRAIT[-1])
    candidate = re.compile(r"\b(?:" + "|".join(map(re.escape, sorted(spellings))) + r")\b")
    adapter = re.compile(rf"\bimpl\s+{PATH.pattern}\s+for\b")
    inherent = re.compile(rf"\bimpl(?:\s*<[^>]*>)?\s*(?:\(\s*)?dyn\s+({PATH.pattern})")
    for module in modules:
        if module.name in {("engines", "native"), ("engines", "native", "registry")}:
            # Registration needs the full type. Inherent methods would expose extra
            # operations to every caller outside the checked trait declaration.
            for block in inherent.finditer(module.surface):
                if names_native_spec(names, module, path_parts(block[1]), (NATIVE_TRAIT,)):
                    raise RuntimeError(location(
                        module.path.relative_to(root), rust.read(module.path).code, module.offset + block.start(),
                        "put inherent operations on the selected policy",
                    ))
            continue
        if not candidate.search(module.syntax):
            continue
        engine = module.name[:1] == ("engines",)
        allowed = [(use.start(), module.syntax.index(";", use.end()) + 1)
                   for use in USE.finditer(module.surface) if engine or (not module.name and use[1])]
        if engine:
            allowed.extend(match.span() for match in adapter.finditer(module.surface))
        code = blank_ranges(module.syntax, sorted(allowed))
        for token in PATH.finditer(code):
            if candidate.search(token[0]) and names_native_spec(names, module, path_parts(token[0]), (NATIVE_TRAIT,)):
                raise RuntimeError(location(
                    module.path.relative_to(root), rust.read(module.path).code, module.offset + token.start(),
                    POLICY_DEPENDENCY,
                ))


def verify_unique_native_spec_result(root, rust, modules, names, selector):
    path, start, end = selector
    for module in modules:
        def native_object(types):
            if re.search(r"\w\s*!\s*[{(\[]", types):
                raise RuntimeError(f"{module.path.relative_to(root)}: cannot scan a Rust type macro reliably")
            return re.search(r"\bdyn\b", types) and any(
                names_native_spec(names, module, path_parts(token[0]), (NATIVE_TRAIT,)) for token in PATH.finditer(types)
            )

        # Refuse aliases to a native trait object so the single-selector rule needs no alias traversal.
        for alias in TYPE_ALIAS.finditer(module.syntax):
            if native_object(alias_type(module.syntax, alias.end())):
                offset = module.offset + alias.start()
                raise RuntimeError(location(module.path.relative_to(root), rust.read(module.path).code, offset,
                                            "only native_spec may return a native spec trait object (type alias)"))
        for function in RUST_FUNCTION.finditer(module.syntax):
            offset = module.offset + function.start()
            if module.path == path and start <= offset < end:
                continue
            params_end = function_params_end(module.syntax, function.end())
            result, _ = return_type(module.syntax, params_end)
            if native_object(result):
                raise RuntimeError(location(module.path.relative_to(root), rust.read(module.path).code, offset,
                                            f"only native_spec may return a native spec trait object ({function[1]})"))


def verify_native_spec_boundary(root, rust=None):
    rust = rust or RustSources(root)
    source = root / "crates/culprit-core/src"
    native = source / "engines/native.rs"
    if not native.is_file():
        for path, code in rust.under(root / "crates") if rust.strict else ():
            if re.search(r"\b(?:trait\s+NativeEngineSpec|fn\s+(?:r#)?native_spec)\b", mask_tokens(code, literals=True)):
                raise RuntimeError(f"{path.relative_to(root)}: NativeEngineSpec is retired; use culprit-knowledge-roster")
        return
    modules = [module for path, _ in rust.under(source.parent) for module in rust.modules[path]]
    names = RustNames(modules, source.parent / "Cargo.toml")
    native_module = next((module for module in modules if module.name == ("engines", "native")
                          and module.path == native), None)
    if not native_module:
        raise RuntimeError("expected Core's engines/native.rs in the module walk")
    selector = verify_native_spec_selector(root, rust, native_module)
    verify_unique_native_spec_result(root, rust, modules, names, selector)
    verify_policy_selectors(root, native_module)
    verify_policy_consumers(root, rust, modules, names)
    return selector
