"""Declared repository inputs shared by the browser builders and public stagers."""
import json
from pathlib import Path
import tomllib

SPEC = Path("dev/browser-inputs.toml")


def export_map(manifest):
    # JSON object equality would lose the priority order of Node's export conditions.
    return json.dumps(manifest.get("exports"), separators=(",", ":"))


class BrowserInputs:
    def __init__(self, root):
        self.root = root
        self.groups = tomllib.loads(self.require_input(SPEC).read_text())

    def path(self, group, name):
        return self.root / self.groups[group][name]

    def viewer_modules(self) -> tuple[Path, ...]:
        """One relative source path for each module emitted by the viewer compiler."""
        source = self.require_input(Path(self.groups["viewer"]["package"]) / "src", directory=True)
        modules = {}
        for path in sorted(source.rglob("*")):
            if path.is_symlink():
                raise RuntimeError(f"refusing symlinked viewer source: {path}")
            if not path.is_file() or path.suffix not in {".ts", ".tsx"}:
                continue
            relative = path.relative_to(source)
            target = relative.with_suffix(".js")
            if target in modules or relative.name.endswith(".d.ts"):
                raise RuntimeError(f"ambiguous viewer module: {relative}")
            modules[target] = relative
        return tuple(modules.values())

    @property
    def node_modules(self):
        manifest = self.path("ui", "manifest")
        lock = self.path("ui", "lock")
        if lock != manifest.with_name("bun.lock") or not lock.is_file():
            raise ValueError(f"expected frozen app dependency lock beside {manifest}: {lock}")
        return manifest.parent / "node_modules"

    def require_input(self, relative, *, directory=False):
        relative = Path(relative)
        path = self.root / relative
        if relative.is_absolute() or ".." in relative.parts or path.resolve() != self.root.resolve() / relative:
            raise RuntimeError(f"browser build input must be at its declared repository path: {relative}")
        if not (path.is_dir() if directory else path.is_file()):
            raise RuntimeError(f"missing browser build input {relative}")
        return path
