"""Group LLVM and Bun coverage by source owner without invoking either compiler."""
from collections import defaultdict
from collections.abc import Mapping
from dataclasses import dataclass
import os
from pathlib import Path
import re

from boundary_cargo import Workspace


def pct(hit: int, total: int) -> str:
    return f"{100 * hit / total:.1f}%" if total else "—"


@dataclass(frozen=True)
class Coverage:
    lines_hit: int = 0
    lines: int = 0
    functions_hit: int = 0
    functions: int = 0
    files: int = 0
    unloaded: int = 0

    def __add__(self, other):
        return Coverage(
            self.lines_hit + other.lines_hit, self.lines + other.lines,
            self.functions_hit + other.functions_hit, self.functions + other.functions,
            self.files + other.files, self.unloaded + other.unloaded,
        )

    def line_rate(self) -> str:
        return pct(self.lines_hit, self.lines)

    def function_rate(self, *, loaded_only: bool) -> str:
        rate = pct(self.functions_hit, self.functions)
        return f"{rate} in loaded files" if loaded_only and self.functions else rate


def rust_by_package(files, workspace: Workspace) -> dict[str, Coverage]:
    """The nearest declared manifest owns the file, including engines and nested members."""
    roots = {manifest.parent for manifest in workspace.manifests.values()}
    by = defaultdict(Coverage)
    for file in files:
        source = workspace.root / file["filename"]
        path = Path(os.path.relpath(source, workspace.root))
        owner = next((parent for parent in path.parents if parent in roots), None)
        area = owner.as_posix() if owner is not None else f"Unassigned ({path.parts[0]})"
        lines = file["summary"]["lines"]
        functions = file["summary"]["functions"]
        by[area] += Coverage(lines["covered"], lines["count"], functions["covered"], functions["count"], files=1)
    return by


def code_lines(path: Path) -> int:
    """Estimate executable lines only for files outside Bun's report."""
    count, block = 0, False
    for line in path.read_text(encoding="utf-8").splitlines():
        text = line.strip()
        if block or text.startswith("/*"):
            block = "*/" not in text
        elif text and not text.startswith("//"):
            count += 1
    return count


def bun_files(app: Path, lcov: str) -> dict[Path, Coverage]:
    """Bun may emit relative or absolute paths. Match the same files on every host."""
    seen = {}
    for record in lcov.split("end_of_record"):
        source = re.search(r"^SF:(.+)$", record, re.M)
        if not source:
            continue
        path = app / source[1].strip().replace("\\", "/")
        counts = dict(re.findall(r"^(LH|LF|FNH|FNF):(\d+)\r?$", record, re.M))
        try:
            seen[Path(os.path.normpath(path))] = Coverage(
                int(counts["LH"]), int(counts["LF"]), int(counts["FNH"]), int(counts["FNF"]), files=1,
            )
        except KeyError as error:
            raise ValueError(f"{path} lacks the {error.args[0]} coverage count") from error
    return seen


def ui_by_area(app: Path, lcov: str) -> dict[str, Coverage]:
    seen = bun_files(app, lcov)
    by = defaultdict(Coverage)
    source = app / "src"
    for path in source.rglob("*.ts*"):
        if path.suffix not in {".ts", ".tsx"} or path.name.endswith(".d.ts") or not path.is_file():
            continue
        relative = path.relative_to(source)
        if "gen" in relative.parts or ".test." in path.name or relative.parts[0] == "test":
            continue
        area = "app/src" if len(relative.parts) == 1 else f"app/src/{relative.parts[0]}"
        if path in seen:
            by[area] += seen[path]
        else:
            by[area] += Coverage(lines=code_lines(path), files=1, unloaded=1)
    return by


def render(backend: Mapping[str, Coverage] | None, front: Mapping[str, Coverage]) -> str:
    lines = ["## Coverage", "", "| Area | Lines | Functions | Files |", "|---|---|---|---|"]
    totals = []
    for label, groups in (("Backend", backend), ("UI", front)):
        if groups is None:
            continue
        ui = label == "UI"
        for area, counts in sorted(groups.items()):
            files = f"{counts.files} ({counts.unloaded} no test loads)" if ui else str(counts.files)
            functions = counts.function_rate(loaded_only=ui)
            lines.append(f"| {area} | {counts.line_rate()} of {counts.lines} | {functions} | {files} |")
        total = sum(groups.values(), Coverage())
        functions = total.function_rate(loaded_only=ui)
        totals.append(f"| **{label}** | **{total.line_rate()}** of {total.lines} | {functions} | |")
    return "\n".join([
        *lines, *totals, "",
        "UI files no test loads count as uncovered, by their lines of code. Bun's own total leaves them out.", "",
    ])
