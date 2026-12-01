"""Compare the candidate's actual ESM namespace and shipped declarations with its last stable release."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile

from .browser_release import ROOT, BrowserInputs, candidate_digest, export_map, parse_xyz, published_baseline, released_package, version_floor
from .browser_candidates import PACKAGES, pack_candidates


def runtime_exports(package):
    # Resolve the package by its own name, through the same export map an ESM consumer uses.
    name = json.loads((package / "package.json").read_text())["name"]
    script = "console.log(JSON.stringify(Object.keys(await import(process.argv[1])).sort()))"
    return json.loads(subprocess.check_output(
        ["node", "--input-type=module", "-e", script, name], cwd=package, text=True))


def declarations(package):
    pkg = package / "pkg"
    if not (pkg / "index.d.ts").is_file():
        raise ValueError(f"missing shipped declarations: {pkg / 'index.d.ts'}")
    return {p.relative_to(pkg): p.read_bytes() for p in pkg.rglob("*.d.ts")}


def check_surface(candidate, released, floor, tag):
    manifest = json.loads((released / "package.json").read_text())
    candidate_manifest = json.loads((candidate / "package.json").read_text())
    if manifest["name"] != candidate_manifest["name"]:
        raise ValueError(f"tag {tag} contains {manifest['name']}, expected {candidate_manifest['name']}. "
                         "Check the destination tag and npm provenance.")
    if tag != "v" + manifest["version"]:
        raise ValueError(f"tag {tag} disagrees with {released / 'package.json'}")
    previous, current = declarations(released), declarations(candidate)
    changed = sorted(str(path) for path in previous.keys() | current.keys() if previous.get(path) != current.get(path))
    if export_map(manifest) != export_map(candidate_manifest):
        changed.append("package.json exports")
    old_names, new_names = runtime_exports(released), runtime_exports(candidate)
    if old_names != new_names:
        changed.append(f"runtime exports {old_names} -> {new_names}")
    minimum = parse_xyz(floor)
    if changed:
        print(f"{manifest['name']} surface changed since {tag}: {', '.join(changed)}")
        if minimum[:2] <= parse_xyz(tag[1:])[:2]:
            raise ValueError(f"raise the {manifest['name']} minor floor in packages/browser-version-floors.json above {tag}")
    return bool(changed)


def compare_release(name, work):
    url = f"https://github.com/culpritsql/culprit-{name}.git"
    repo = work / f"{name}-released"
    subprocess.run(["git", "clone", "--quiet", "--filter=blob:none", "--no-checkout", url, repo], check=True)
    subprocess.run(["git", "-C", repo, "fetch", "--quiet", "--tags", "origin"], check=True)
    package = "@culpritsql/" + name
    baseline = published_baseline(repo, package)
    candidate = work / name
    PACKAGES[name](candidate, include_workflows=False)
    receipt = {**baseline, "candidate_sha256": candidate_digest(candidate)}
    with released_package(repo, baseline["commit"], parent=work) as released:
        changed = check_surface(candidate, released, version_floor(ROOT, package), baseline["tag"])
    print(f"{package} compared with {baseline['tag']} at {baseline['commit']}: {'changed' if changed else 'unchanged'}")
    return receipt, changed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package", choices=[*PACKAGES, "both"])
    parser.add_argument("--github-output", type=Path)
    parser.add_argument("--pack-to", type=Path, help="Keep verified npm archives for the downstream job steps")
    parser.add_argument("--pack-when", choices=("always", "changed"), default="always")
    args = parser.parse_args()
    scratch = ROOT / "target/tmp-builder"
    scratch.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=scratch) as tmp:
        work = Path(tmp)
        # Both ESM entry points resolve their external React and icon imports from the same frozen app install.
        (work / "node_modules").symlink_to(BrowserInputs(ROOT).node_modules, target_is_directory=True)
        results = {name: compare_release(name, work) for name in (PACKAGES if args.package == "both" else [args.package])}
        changed = any(changed for _, changed in results.values())
        digests = None
        if args.pack_to and (changed or args.pack_when == "always"):
            digests = pack_candidates(work, args.pack_to.resolve(), {name: receipt for name, (receipt, _) in results.items()})
    if args.github_output:
        with args.github_output.open("a") as out:
            print("changed=" + str(changed).lower(), file=out)
            if digests is not None:
                print("archive_digests=" + json.dumps(digests, separators=(",", ":")), file=out)
            if args.package != "both":
                print("receipt=" + json.dumps(results[args.package][0], separators=(",", ":")), file=out)


if __name__ == "__main__":
    main()
