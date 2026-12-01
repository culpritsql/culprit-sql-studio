"""Release policy shared by the two public browser package repositories."""
from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile
from urllib.parse import quote
from urllib.request import urlopen

from .inputs import BrowserInputs, export_map

ROOT = Path(__file__).resolve().parents[2]

VERSION = r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"


def version_floor(root, package):
    return json.loads((root / "packages/browser-version-floors.json").read_text())[package]


def meaningful_digests(repo_dir: Path, *, pkg_only: bool = False) -> dict[str, str]:
    """Hash syncable files, excluding destination-owned workflows and host build metadata."""
    base = repo_dir / "pkg" if pkg_only else repo_dir
    digests = {}
    for path in sorted(base.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(repo_dir).as_posix()
        if rel.startswith((".git/", ".github/")) or rel == "pkg/build-report.json":
            continue
        digests[rel] = hashlib.sha256(path.read_bytes()).hexdigest()
    return digests


def has_meaningful_changes(staged_dir: Path, target_dir: Path) -> bool:
    return meaningful_digests(staged_dir) != meaningful_digests(target_dir)


def public_manifest(staged):
    return json.loads((staged / "package.json").read_text())


def has_pkg_changes(staged_dir: Path, previous_release_dir: Path) -> bool:
    return (export_map(public_manifest(staged_dir)) != export_map(public_manifest(previous_release_dir))
            or meaningful_digests(staged_dir, pkg_only=True) != meaningful_digests(previous_release_dir, pkg_only=True))


def candidate_digest(staged):
    manifest = public_manifest(staged)
    del manifest["version"]
    manifest["exports"] = export_map(manifest)
    # Include the public manifest, the shipped payload and npm's implicit README and LICENSE.
    files = meaningful_digests(staged, pkg_only=True)
    for name in ("README.md", "LICENSE"):
        files[name] = hashlib.sha256((staged / name).read_bytes()).hexdigest()
    record = json.dumps([manifest, files], sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(record).hexdigest()


def parse_xyz(version: str) -> tuple[int, int, int]:
    match = re.fullmatch(VERSION, version)
    if not match:
        raise RuntimeError(f"invalid X.Y.Z semver: {version!r}")
    return tuple(map(int, match.groups()))


def highest_stable(versions):
    return max((v for v in versions if re.fullmatch(VERSION, v)), key=parse_xyz, default=None)


def newer_prerelease(versions, stable):
    """SemVer precedence ignores build metadata and compares numeric prerelease identifiers numerically."""
    minimum = parse_xyz(stable)
    newer = []
    for version in versions:
        core, separator, suffix = version.partition("+")[0].partition("-")
        if not separator or not re.fullmatch(VERSION, core) or parse_xyz(core) <= minimum:
            continue
        identifiers = suffix.split(".")
        if not all(re.fullmatch(r"[a-zA-Z0-9-]+", part) for part in identifiers):
            continue
        if any(part.isdigit() and len(part) > 1 and part.startswith("0") for part in identifiers):
            continue
        order = tuple((0, int(part)) if part.isdigit() else (1, part) for part in identifiers)
        newer.append((parse_xyz(core), order, version))
    return max(newer)[2] if newer else None


def registry_identity(package):
    url = "https://registry.npmjs.org/" + quote(package, safe="")
    try:
        # Anonymous full packument; the latest dist-tag can point below the highest stable version.
        with urlopen(url, timeout=30) as response:
            metadata = json.load(response)
        version = highest_stable(metadata["versions"])
        if version is None:
            raise ValueError("no published stable X.Y.Z")
        prerelease = newer_prerelease(metadata["versions"], version)
        if prerelease:
            raise RuntimeError(f"{package}: npm prerelease {prerelease} is newer than stable {version}. "
                               "Decide whether to promote the prerelease line or explicitly authorize "
                               "continuing the older stable line before releasing.")
        release = metadata["versions"][version]
        if (metadata["name"], release["name"], release["version"]) != (package, package, version):
            raise ValueError(f"registry package/version identity disagrees at {version}")
        commit = release.get("gitHead")
        if not isinstance(commit, str) or not re.fullmatch(r"[a-f0-9]{40}", commit):
            raise ValueError(f"npm {version} has missing or invalid gitHead {commit!r}")
        return version, commit
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise RuntimeError(f"Cannot verify {package} on npm: {error}. Check registry access and the "
                           "destination publish run and provenance before retrying.") from error


def published_baseline(repo, package):
    tags = subprocess.check_output(["git", "-C", repo, "tag", "-l", "v*"], text=True).splitlines()
    version = highest_stable(tag[1:] for tag in tags)
    tag = "v" + version if version else None
    commit = None
    if tag:
        resolved = subprocess.run(["git", "-C", repo, "rev-parse", "--verify", f"refs/tags/{tag}^{{commit}}"],
                                  text=True, capture_output=True)
        if resolved.returncode == 0:
            commit = resolved.stdout.strip()
    published, identity = registry_identity(package)
    if (version, commit) != (published, identity):
        raise RuntimeError(f"{package}: highest stable Git tag {tag} at {commit} disagrees with npm "
                           f"{published} at {identity}. Check destination tags, the npm publish run and provenance.")
    return {"tag": tag, "commit": commit}


@contextmanager
def released_package(repo, commit, *, parent=None):
    # Read the exact commit without checking out or modifying the destination repository.
    with tempfile.TemporaryDirectory(dir=parent) as tmp:
        directory = Path(tmp)
        archive = directory / "release.tar"
        subprocess.run(["git", "-C", repo, "archive", "-o", archive, commit, "pkg", "package.json"], check=True)
        with tarfile.open(archive) as tar:
            tar.extractall(directory, filter="data")
        yield directory


def resolve_next_version(floor, baseline, *, pkg_changed):
    major, minor, patch = parse_xyz(baseline)
    minimum = parse_xyz(floor)
    if not pkg_changed:
        return baseline, False
    return ".".join(map(str, max(minimum, (major, minor, patch + 1)))), True


def resolve_staged_release(staged_dir, target_repo_dir, receipt, *, root=ROOT):
    manifest = public_manifest(staged_dir)
    baseline = published_baseline(target_repo_dir, manifest["name"])
    verified = {**baseline, "candidate_sha256": candidate_digest(staged_dir)}
    if receipt != verified:
        raise RuntimeError(f"Verified release receipt disagrees with publisher for {manifest['name']}: "
                           f"checked {receipt!r}, rebuilt {verified!r}. Recheck the candidate and published baseline.")
    floor = version_floor(root, manifest["name"])
    with released_package(target_repo_dir, baseline["commit"], parent=staged_dir.parent) as previous:
        changed = has_pkg_changes(staged_dir, previous)
    version, should_tag = resolve_next_version(floor, baseline["tag"][1:], pkg_changed=changed)
    manifest["version"] = version
    (staged_dir / "package.json").write_text(json.dumps(manifest, indent=2) + "\n")
    return {"version": version, "should_tag": should_tag, "prev_tag": baseline["tag"]}
