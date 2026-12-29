#!/usr/bin/env python3
"""Build both browser packages and exercise their tarballs in disposable copies of the JS consumers."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib

from .browser_candidates import PACKAGES, pack_candidates

ROOT = Path(__file__).resolve().parents[2]
SCRATCH = ROOT / 'target/tmp-builder'
CONSUMERS = ('culprit-explain', 'culprit-blog', 'culprit-vscode', 'culprit-devtools', 'culprit-test', 'culprit-ci', 'culprit-fleet')


def run(*command, cwd=ROOT, **kwargs):
    print(f'[{cwd.name}] {" ".join(map(str, command))}', flush=True)
    return subprocess.run(command, cwd=cwd, check=True, text=True, **kwargs)


def build_packages(toolchain_bin):
    env = os.environ.copy()
    if toolchain_bin:
        env['PATH'] = str(toolchain_bin) + os.pathsep + env['PATH']
    run(sys.executable, '-B', 'dev/build-wasm.py', '--bindgen', env.get('WASM_BINDGEN', 'wasm-bindgen'), env=env)
    run(sys.executable, '-B', 'dev/build-plan-viewer.py', env=env)


def copy_checkout(source, destination):
    # Only tracked sources, including Fleet's initialized submodule. Never carry .git,
    # installed dependencies, build output, or links back into a developer's checkout.
    paths = run('git', 'ls-files', '-z', '--recurse-submodules', cwd=source, stdout=subprocess.PIPE).stdout
    for name in paths.split('\0')[:-1]:
        path = source / name
        if not path.resolve().is_relative_to(source.resolve()):
            raise ValueError(f'{source.name}: tracked file points outside the checkout: {name}')
        copied = destination / name
        copied.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, copied)


def install_candidates(copy, dependencies, archives, handoff):
    selected = sorted(archives.keys() & dependencies.keys())
    if not selected:
        raise ValueError(f"{copy.name} has no browser package dependency")
    handoff.mkdir()
    specs = []
    for package in selected:
        source, expected = archives[package]
        payload = source.read_bytes()
        if hashlib.sha256(payload).hexdigest() != expected:
            raise ValueError(f"{copy.name}: archive for {package} differs from its verified SHA-256 {expected}")
        local = handoff / source.name
        local.write_bytes(payload)
        specs.append(f"{package}@file:{os.path.relpath(local, copy)}")
    run("bun", "add", "--no-save", *specs, cwd=copy)
    for package in selected:
        installed = copy / "node_modules" / package
        with tarfile.open(handoff / archives[package][0].name) as archive:
            for member in archive:
                if member.isfile() and member.name.startswith("package/pkg/"):
                    path = installed / member.name.removeprefix("package/")
                    if path.read_bytes() != archive.extractfile(member).read():
                        raise ValueError(f"{copy.name} did not install the candidate {package}/{path.name}")


def build_fleet_server(copy):
    # Cargo discovers the enclosing Culprit workspace because this standalone clone is under target/.
    # Give only the throwaway root its own workspace, preserving the vendored crate's workspace and lockfile.
    manifest = copy / "Cargo.toml"
    if "workspace" not in tomllib.loads(manifest.read_text()):
        with manifest.open("a") as out:
            out.write('\n[workspace]\nexclude = ["vendor"]\n')
    # This folder is built once and thrown away. Debug information and incremental files take a fifth of that build.
    environment = os.environ | {"CARGO_PROFILE_DEV_DEBUG": "0", "CARGO_INCREMENTAL": "0"}
    run("cargo", "build", "--locked", cwd=copy, env=environment)


def check_consumer(name, source, copy, archives, handoff):
    copy_checkout(source, copy)
    manifest = json.loads((copy / "package.json").read_text())
    if archives:
        install_candidates(copy, manifest["dependencies"], archives, handoff)
    else:
        run("bun", "install", "--frozen-lockfile", cwd=copy)
    scripts = manifest['scripts']
    run('bun', 'run', 'typecheck' if 'typecheck' in scripts else 'check', cwd=copy)
    if name == 'culprit-fleet':
        build_fleet_server(copy)
        run('bun', 'run', 'build', cwd=copy)
        run('bun', 'x', '--no-install', 'playwright', 'install', '--only-shell', 'chromium', cwd=copy)
        run('bun', 'run', 'test:e2e', cwd=copy)
    else:
        # These suites exercise their built extension, CLI or matcher entry point.
        if name in {'culprit-vscode', 'culprit-devtools', 'culprit-test', 'culprit-ci'}:
            run('bun', 'run', 'build', cwd=copy)
        run('bun', 'run', 'test', cwd=copy)


def check_consumers(location, archives, names):
    failures = []
    for name in names:
        source = location / name
        if name == 'culprit-fleet' and not source.exists():
            source = location / 'culprit-web'
        try:
            with tempfile.TemporaryDirectory(prefix=name + '-', dir=SCRATCH) as tmp:
                check_consumer(name, source, Path(tmp) / name, archives, Path(tmp) / "archives")
        except (OSError, ValueError, subprocess.CalledProcessError) as error:
            print(f'{name} failed: {error}', file=sys.stderr, flush=True)
            failures.append(name)
    if failures:
        raise SystemExit('Failed consumers: ' + ', '.join(failures))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('consumers', type=Path, help='Directory containing the seven initialized checkouts')
    parser.add_argument('--wasm-toolchain-bin', type=Path, help='Use rustup binaries only for the two browser builds')
    parser.add_argument('--already-built', action='store_true', help='Exercise the candidates built earlier in this CI job')
    parser.add_argument('--verified-archives', type=Path, help='Directory packed by the surface check')
    parser.add_argument('--archive-digests', type=json.loads, help='Archive SHA-256 values from the surface check')
    parser.add_argument('--baseline', choices=CONSUMERS, action='append', help='Diagnose a consumer with its own locked packages')
    options = parser.parse_args()
    SCRATCH.mkdir(parents=True, exist_ok=True)
    if options.baseline:
        check_consumers(options.consumers.resolve(), {}, options.baseline)
        return
    if (options.verified_archives is None) != (options.archive_digests is None):
        parser.error("--verified-archives and --archive-digests must be supplied together")
    with tempfile.TemporaryDirectory(prefix='browser-packages-', dir=SCRATCH) as tmp:
        if options.verified_archives is None:
            if not options.already_built:
                build_packages(options.wasm_toolchain_bin)
            directory = Path(tmp)
            digests = pack_candidates(directory, directory, {})
        else:
            directory = options.verified_archives.resolve()
            digests = options.archive_digests
            if not isinstance(digests, dict) or set(digests) != set(PACKAGES):
                parser.error("expected a verified archive digest for each browser package")
        archives = {f"@culpritsql/{name}": (directory / f"{name}.tgz", digest) for name, digest in digests.items()}
        check_consumers(options.consumers.resolve(), archives, CONSUMERS)


if __name__ == '__main__':
    main()
