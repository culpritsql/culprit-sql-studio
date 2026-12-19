"""Normal, development, build and target-specific Cargo dependency declarations."""
from pathlib import Path
import tomllib

MODEL_PACKAGE = "culprit-model"


def dependency_entries(manifest):
    tables = [("", manifest)]
    tables.extend((f"target.{target}.", table) for target, table in manifest.get("target", {}).items())
    for prefix, table in tables:
        for section in ("dependencies", "build-dependencies", "dev-dependencies"):
            for alias, spec in table.get(section, {}).items():
                yield f"{prefix}{section}.{alias}", section, alias, spec


def dependency_spec(declaration):
    return {"version": declaration} if isinstance(declaration, str) else dict(declaration)


def resolve_spec(inherited, alias, declaration, site):
    """Apply the workspace version, alias and additive features to one declaration."""
    spec = dependency_spec(declaration)
    if not spec.get("workspace"):
        return spec
    name = spec.get("package")
    key = name if name in inherited else (alias if alias in inherited else (name or alias))
    if key not in inherited:
        raise RuntimeError(f"{site} has no workspace dependency")
    parent = dependency_spec(inherited[key])
    features = parent.get("features", []) + spec.get("features", [])
    return {**parent, **spec, "features": features}


def resolved_dependency_entries(root, manifest):
    data = tomllib.loads(manifest.read_text())
    workspace = root / "Cargo.toml"
    inherited = tomllib.loads(workspace.read_text()).get("workspace", {}).get("dependencies", {}) if workspace.is_file() else {}
    for location, kind, alias, declaration in dependency_entries(data):
        spec = resolve_spec(inherited, alias, declaration, f"{manifest}: {location}")
        base = root if spec.get("workspace") else manifest.parent
        dependency_path = (base / spec["path"]).resolve() if "path" in spec else None
        yield location, kind, alias, spec.get("package", alias), spec, dependency_path


class Workspace:
    """Declared Cargo members and dependency declarations, without resolving or compiling packages."""

    def __init__(self, root: Path, overlay: Path | None = None):
        self.root = root
        self.overlay = overlay
        table = self.load(Path("Cargo.toml"))["workspace"]
        self.workspace = table.get("dependencies", {})
        self.manifests: dict[str, Path] = {}
        self.packages = {}
        included = self.manifest_paths(table.get("members", ()))
        excluded = self.manifest_paths(table.get("exclude", ()))
        for path in sorted(included - excluded):
            self.add_package(path)

    def manifest_paths(self, patterns):
        return {
            manifest.relative_to(base)
            for base in (self.root, self.overlay) if base is not None
            for pattern in patterns
            for manifest in base.glob(f"{pattern}/Cargo.toml") if manifest.is_file()
        }

    def load(self, path):
        selected = self.overlay / path if self.overlay and (self.overlay / path).exists() else self.root / path
        return tomllib.loads(selected.read_text())

    def add_package(self, path):
        manifest = self.load(path)
        name = manifest["package"]["name"]
        if name in self.manifests:
            raise ValueError(f"duplicate package {name} in {self.manifests[name]} and {path}")
        self.manifests[name] = path
        self.packages[name] = manifest

    def dependencies(self, package, *, include_dev=False):
        merged = {}
        for location, kind, alias, declaration in dependency_entries(self.packages[package]):
            if kind == "dev-dependencies" and not include_dev:
                continue
            spec = resolve_spec(self.workspace, alias, declaration, f"{package}: {location}")
            merged.setdefault(alias, []).append(spec)
        return merged
