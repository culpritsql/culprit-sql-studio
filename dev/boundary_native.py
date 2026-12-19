"""One native dispatch entry in Core, regardless of type aliases or module paths."""
import re

from boundary_rust import (
    BRACES, PATH, RUST_FUNCTION, TYPE_ALIAS, RustNames, RustSources, after_balanced, alias_type,
    function_params_end, location, mask_tokens, path_parts, return_type,
)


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
        if "native_spec" in body:
            syntax = mask_tokens(body, literals=True)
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
    # Typed wire validators may use the same dispatch without first constructing a portable handle.
    # Require the admitted entry to be an exact forwarder and the ID entry to be its adjacent,
    # crate-private implementation. The rest of the module is still checked for a second selector.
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


NATIVE_TRAIT = ("engines", "native", "NativeEngineSpec")


def names_native_spec(names, module, parts, items):
    return any(parts[-1] == item[-1] for item in items) or names.resolve(module.name, parts) in items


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
        if rust.strict:
            raise RuntimeError("expected Core's engines/native.rs")
        return
    modules = [module for path, _ in rust.under(source.parent) for module in rust.modules[path]]
    names = RustNames(modules, source.parent / "Cargo.toml")
    native_module = next((module for module in modules if module.name == ("engines", "native")
                          and module.path == native), None)
    if not native_module:
        raise RuntimeError("expected Core's engines/native.rs in the module walk")
    selector = verify_native_spec_selector(root, rust, native_module)
    verify_unique_native_spec_result(root, rust, modules, names, selector)
    return selector
