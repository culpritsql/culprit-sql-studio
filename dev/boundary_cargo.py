"""Normal, development, build and target-specific Cargo dependency declarations."""
import tomllib

MODEL_PACKAGE = "culprit-model"


def dependency_entries(manifest):
    tables = [("", manifest)]
    tables.extend((f"target.{target}.", table) for target, table in manifest.get("target", {}).items())
    for prefix, table in tables:
        for section in ("dependencies", "build-dependencies", "dev-dependencies"):
            for alias, spec in table.get(section, {}).items():
                yield f"{prefix}{section}.{alias}", section, alias, spec


def resolved_dependency_entries(root, manifest):
    data = tomllib.loads(manifest.read_text())
    workspace = root / "Cargo.toml"
    inherited = tomllib.loads(workspace.read_text()).get("workspace", {}).get("dependencies", {}) if workspace.is_file() else {}
    for location, kind, alias, declaration in dependency_entries(data):
        spec = declaration if isinstance(declaration, dict) else {}
        if spec.get("workspace"):
            package_name = spec.get("package")
            key = package_name if package_name in inherited else (alias if alias in inherited else (package_name or alias))
            if key not in inherited:
                raise RuntimeError(f"{manifest}: {location} has no workspace dependency")
            shared = inherited[key]
            if isinstance(shared, dict):
                spec = {**shared, **spec}
            base = root
        else:
            base = manifest.parent
        dependency_path = (base / spec["path"]).resolve() if "path" in spec else None
        yield location, kind, alias, spec.get("package", alias), spec, dependency_path
