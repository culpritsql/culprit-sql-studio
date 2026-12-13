"""Refresh and verify the external Cargo atlas from locked, all-features metadata."""

from collections import Counter
import json
from pathlib import Path
import re

from dependency_page import Package


NORMAL, BUILD, DEV = 1, 2, 4
KINDS = {None: NORMAL, "normal": NORMAL, "build": BUILD, "dev": DEV}
DATA = re.compile(r"^const DATA=(\{.*\});$", re.MULTILINE)


def node_key(name, version, path):
    # A workspace member survives renames of its directory and version bumps.
    return (name, "" if path else version)


def node_index(nodes):
    ids = {node_key(name, version, path): number for number, name, version, path in nodes}
    if len(ids) != len(nodes) or len(set(ids.values())) != len(nodes):
        raise ValueError("the atlas needs a unique ID and identity for each package")
    return ids


def measured_nodes(metadata, baseline):
    existing = node_index(baseline)
    next_id = max(existing.values(), default=-1) + 1
    workspace = Path(metadata["workspace_root"])
    members = set(metadata["workspace_members"])
    numbers = {}
    nodes = []
    for package in sorted(metadata["packages"], key=lambda p: (p["name"], p["version"])):
        identity, name, version = package["id"], package["name"], package["version"]
        path = ""
        if identity in members:
            path = Path(package["manifest_path"]).relative_to(workspace).as_posix()
        key = node_key(name, version, path)
        if key not in existing:
            existing[key] = next_id
            next_id += 1
        numbers[identity] = existing[key]
        nodes.append([existing[key], name, version, path])
    node_index(nodes)
    if not members.issubset(numbers) or len(numbers) != len(nodes):
        raise ValueError("incomplete or duplicate Cargo package IDs")
    return numbers, sorted(nodes)


def measured_edges(metadata, numbers):
    resolved = metadata.get("resolve") or {}
    nodes = resolved.get("nodes", [])
    if set(numbers) != {node["id"] for node in nodes} or len(nodes) != len(numbers):
        raise ValueError("Cargo metadata is missing its complete dependency resolution")
    edges = {}
    for node in nodes:
        for dep in node["deps"]:
            pair = numbers[node["id"]], numbers[dep["pkg"]]
            if not dep["dep_kinds"]:
                raise ValueError("Cargo dependency without a kind")
            for edge in dep["dep_kinds"]:
                edges[pair] = edges.get(pair, 0) | KINDS[edge["kind"]]
    return [[source, target, mask] for (source, target), mask in sorted(edges.items())]


def verify_workspace(snapshot, graph: dict[str, Package]):
    names = {number: name for number, name, _, path in snapshot["nodes"] if path}
    paths = {name: path for _, name, _, path in snapshot["nodes"] if path}
    if paths != {name: package.manifest.as_posix() for name, package in graph.items()}:
        raise ValueError("Cargo workspace membership or manifest paths differ from the dependency guide")
    actual = {(names[a], names[b]) for a, b, mask in snapshot["edges"]
              if a in names and b in names and mask & (NORMAL | BUILD)}
    expected = {(name, dep) for name, package in graph.items() for dep in package.required | package.optional}
    if expected != actual:
        raise ValueError(f"workspace graph mismatch, missing {sorted(expected - actual)}, extra {sorted(actual - expected)}")


def measured_snapshot(metadata, revision, graph, *, baseline=()):
    numbers, nodes = measured_nodes(metadata, baseline)
    snapshot = {"sha": revision[:9], "nodes": nodes, "edges": measured_edges(metadata, numbers)}
    verify_workspace(snapshot, graph)
    return snapshot


def measured_totals(snapshot):
    kinds = Counter(mask for _, _, mask in snapshot["edges"])
    return {
        "revision": snapshot["sha"],
        "resolved_packages": len(snapshot["nodes"]),
        "all_dependency_pairs": len(snapshot["edges"]),
        "runtime_or_build_pairs": sum(count for mask, count in kinds.items() if mask & (NORMAL | BUILD)),
        "dev_only_pairs": kinds[DEV],
    }


def read_atlas(html):
    matches = DATA.findall(html)
    if len(matches) != 1:
        raise ValueError("expected one const DATA object in the dependency atlas")
    atlas = json.loads(matches[0])
    if set(atlas) != {"staging", "local", "cuts"}:
        raise ValueError("unknown atlas schema")
    for snapshot in (atlas["staging"], atlas["local"]):
        ids = set(node_index(snapshot["nodes"]).values())
        if not ids or not re.fullmatch(r"[a-f0-9]{7,40}", snapshot["sha"]):
            raise ValueError("invalid atlas snapshot")
        for a, b, mask in snapshot["edges"]:
            if a not in ids or b not in ids or mask not in range(1, 8):
                raise ValueError("invalid atlas edge")
    return atlas


def measured_template(html):
    """Retire the old simulation controls once. Both remaining snapshots are measured."""
    if "Local G86" not in html:
        return html
    footer = (
        '<footer><span id="source"></span><details><summary>How to read the graph</summary>'
        '<p>Both revisions use Cargo metadata with all workspace features and all target conditions. '
        'Each arrow represents one importer and dependency pair. The graph includes runtime and build dependencies. '
        'Turn on dev dependencies to see test edges, which can introduce cycles.</p>'
        '<p>The index includes isolated packages. A dependency can remain in both revisions and change kind.</p>'
        '</details></footer>'
    )
    html = re.sub(r'^<label>Baseline <select id="base">.*</select></label>$', "", html, flags=re.MULTILINE)
    html = re.sub(r'^<footer>.*</footer>$', footer, html, flags=re.MULTILINE)
    replacements = {
        'snapshots[$("base").value]': 'snapshots.staging',
        '["base","mode","scope"': '["mode","scope"',
        'const title=$("base").value==="local"?"Local G86":"Pushed staging";': 'const title="Staging baseline";',
        "Baseline + target changes": "Changes since baseline",
        "Baseline → target changes": "Changes since baseline",
        "Removed by target": "Removed since baseline",
        "Measured staging → G86 difference": "Measured dependency change",
        "Target projection": "Current graph",
        " → target": " → current",
        "Pushed staging ": "Staging baseline ",
        "local G86 ": "current revision ",
    }
    for old, new in replacements.items():
        html = html.replace(old, new)
    if "G86" in html or '$("base")' in html:
        raise ValueError("atlas template contains unrecognized historical controls")
    return html


def refresh_atlas(template, snapshot):
    atlas = read_atlas(template)
    # Keep the original measured comparison point. A real revision supersedes all projected cuts.
    atlas.update(local=snapshot, cuts=[])
    payload = json.dumps(atlas, separators=(",", ":"), ensure_ascii=True).replace("<", r"\u003c")
    html = DATA.sub(lambda _: f"const DATA={payload};", measured_template(template))
    if read_atlas(html) != atlas:
        raise ValueError("dependency atlas did not round-trip")
    return html
