"""Resolve the same repository inputs for packaging and CI's push filters."""
import ast
from pathlib import Path
import sys
import tomllib

from browser.inputs import BrowserInputs as PackageInputs, SPEC, export_map
from browser_import_policy import verify_explicit_imports


def module_files(base, name):
    """Return a module or namespace directory and the Python files loaded along its package path."""
    path = base
    files = []
    for part in name.split(".") if name else ():
        path = path / part
        init = path / "__init__.py"
        if init.is_file():
            files.append(init)
        elif path.with_suffix(".py").is_file():
            path = path.with_suffix(".py")
            files.append(path)
        elif not path.is_dir():
            return None, []
    return path, files


def imported_files(source, roots, root):
    tree = ast.parse(source.read_text(), filename=str(source))
    verify_explicit_imports(tree, source.relative_to(root))
    for node in ast.walk(tree):
        if not isinstance(node, (ast.Import, ast.ImportFrom)):
            continue
        names = [item.name for item in node.names] if isinstance(node, ast.Import) else [node.module or ""]
        relative = isinstance(node, ast.ImportFrom) and node.level
        if relative and node.level >= len(source.relative_to(root).parts):
            raise RuntimeError(f"packaging relative import outside the repository in {source}:{node.lineno}")
        bases = [source.parents[node.level - 1]] if relative else roots
        for name in names:
            resolved = False
            for base in bases:
                module, files = module_files(base, name)
                if module is None:
                    continue
                resolved = True
                yield from files
                if isinstance(node, ast.ImportFrom) and module.is_dir():
                    for item in node.names:
                        _, child_files = module_files(module, item.name)
                        yield from child_files
            if not resolved and (relative or name.split(".")[0] not in sys.stdlib_module_names):
                raise RuntimeError(f"cannot resolve packaging import {name!r} in {source}:{node.lineno}")


class BrowserInputs(PackageInputs):
    def workspace_manifests(self):
        workspace = tomllib.loads(self.path("cargo", "manifest").read_text())["workspace"]
        for member in workspace["members"]:
            for directory in self.root.glob(member):
                yield directory / "Cargo.toml"

    def python_inputs(self):
        # Walk literal imports, including imports inside functions, without executing the tools.
        # Refuse star imports, search-path changes and literal dynamic imports. Computed module
        # names and files opened by subprocesses are outside this rule.
        pending = [self.root / p for p in self.groups["tools"].values() if p.endswith(".py")]
        roots = {self.root, *(p.parent for p in pending)}
        visited = set()
        while pending:
            source = pending.pop()
            if source in visited:
                continue
            if not source.is_relative_to(self.root):
                raise RuntimeError(f"packaging import outside the repository: {source}")
            self.require_input(source.relative_to(self.root))
            visited.add(source)
            pending.extend(imported_files(source, roots, self.root))
        return {p.relative_to(self.root).as_posix() for p in visited}

    def verify_directory(self, directory, *, package):
        # Bun links installed dependencies below each workspace package. Source trees and
        # the install root itself must still be real repository paths.
        installed = directory / "node_modules" if package else None
        pending = [directory]
        while pending:
            for child in pending.pop().iterdir():
                if child.is_symlink() or not (child.is_file() or child.is_dir()):
                    raise RuntimeError(f"invalid browser build input {child.relative_to(self.root)}")
                if child.is_dir() and child != installed:
                    pending.append(child)

    def filter_inputs(self):
        helper = Path("dev") / Path(__file__).name
        self.require_input(helper)
        names = {SPEC.as_posix(), helper.as_posix()}
        for group in self.groups.values():
            for value in group.values():
                directory = value.endswith("/")
                path = self.require_input(value, directory=directory)
                if directory:
                    self.verify_directory(path, package=value == group.get("package"))
                names.add(value + "**" if directory else value)
        for manifest in self.workspace_manifests():
            relative = manifest.relative_to(self.root)
            self.require_input(relative)
            names.add(relative.as_posix())
        return names | self.python_inputs()
