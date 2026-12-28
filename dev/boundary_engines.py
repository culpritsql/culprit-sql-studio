"""Protect the native producer graph and the package set selected by each application."""
from collections import deque
from pathlib import Path


PROVIDER_CONTRACT = "culprit-provider-contract"
PROVIDER_ROSTER = "culprit-provider-roster"
APPLICATION = {
    "culprit-core", "culprit-knowledge-roster", "culprit-portable-roster",
    "culprit-workspace", PROVIDER_ROSTER,
}
# The first three use engine names inside the workspace. Products expose engine-<name>.
SINGLE_ENGINE_ROOTS = {
    "culprit-core": "", PROVIDER_ROSTER: "", "culprit-workspace": "",
    "culprit-cli": "engine-", "culprit-mcp": "engine-", "culprit-native-collector": "engine-",
}
LIVE_ROOTS = {PROVIDER_ROSTER, "culprit-workspace", "culprit-cli", "culprit-mcp"}


def binding_owner(relative, registered):
    """Only a selected engine's own projection directory may mention that engine."""
    path = Path(relative)
    bindings = Path("crates") / PROVIDER_ROSTER / "src/bindings"
    if path.is_relative_to(bindings):
        parts = path.relative_to(bindings).parts
        if len(parts) > 1 and parts[0] in registered:
            return parts[0]
    return None


def engine_owners(workspace):
    """Use the package's declared path, including any new engine and all family packages."""
    return {package: path.parts[2] for package, path in workspace.manifests.items()
            if path.parts[:2] == ("crates", "engines")}


def _local_edges(workspace, package, *, development):
    return {entry.get("package", alias)
            for alias, entries in workspace.dependencies(package, include_dev=development).items()
            for entry in entries if entry.get("package", alias) in workspace.packages}


def verify_producer_paths(workspace, owners, family, clients):
    """Check optional, renamed, build, and platform-specific edges even if this build omits them.

    The root's tests must remain isolated too. Cargo does not propagate dev dependencies to
    consumers, so a lower library's own fixtures aren't part of another package's graph.
    """
    shared = {package: _local_edges(workspace, package, development=False) for package in workspace.packages}
    for root in sorted({*owners, PROVIDER_CONTRACT}):
        owner = owners.get(root)
        allowed = {owner, family} if owner in clients else {owner}
        # A family has no installable profile. Its own tests exercise a member's
        # portable profile, never a sibling driver or a dependency inherited by a build.
        fixtures = {f"culprit-{client}-portable" for client in clients} if owner == family else set()
        seen = {root}
        pending = deque([(root,)])
        while pending:
            path = pending.popleft()
            package = path[-1]
            edges = _local_edges(workspace, root, development=True) if package == root else shared[package]
            for dependency in sorted(edges - seen):
                route = (*path, dependency)
                fixture = package == root and dependency in fixtures and dependency not in shared[root]
                if not fixture and (dependency in APPLICATION or (dependency in owners and owners[dependency] not in allowed)):
                    raise RuntimeError(f"native producer dependency crosses its boundary: {' -> '.join(route)}")
                seen.add(dependency)
                pending.append(route)


def verify_engine_selection(package, feature, selected, graph, owners, family, clients, layers):
    """A missing driver is just as wrong as pulling in an unrelated engine."""
    installed = {owners[member] for member in graph if member in owners}
    expected = {selected} if selected else set()
    if selected in clients:
        expected.add(family)
    if installed != expected:
        raise RuntimeError(f"{package} [{feature}] compiled engine owners {sorted(installed)}, expected {sorted(expected)}")
    for member, owner in owners.items():
        required = owner in expected and (layers[member] in {"portable", "knowledge"} or package in LIVE_ROOTS)
        if required != (member in graph):
            problem = "missing" if required else "unexpected"
            raise RuntimeError(f"{package} [{feature}] {problem} {member}")


def verify_selections(workspace, hosts, family, clients, *, resolve=None):
    """Compare separately resolved roots so Cargo cannot unify them into a full build."""
    owners = engine_owners(workspace)
    layers = {name: workspace.manifests[name].parent.name for name in owners}
    for package, prefix in SINGLE_ENGINE_ROOTS.items():
        for selected in ("", *sorted(hosts.values())):
            feature = prefix + selected if selected else ""
            if resolve is None:
                graph = workspace.closure([feature] if feature else [], package=package)
            else:
                graph = resolve(package, feature, "all")
            verify_engine_selection(package, feature, selected, graph, owners, family, clients, layers)
