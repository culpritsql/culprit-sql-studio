"""Check that an external Rust call fails at its marked argument for the expected reason."""

from contextlib import contextmanager
from dataclasses import dataclass
from functools import cache
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
from tempfile import TemporaryDirectory
import tomllib


ROOT = Path(__file__).resolve().parent.parent
BUILD_TIMEOUT = 600
COMPILER_TIMEOUT = 60


def run_child(command, *, cwd=None, env=None, timeout=COMPILER_TIMEOUT):
    """Bound and reap the child before its caller removes the private directory."""
    group = {"start_new_session": True} if os.name == "posix" else {}
    with subprocess.Popen(command, cwd=cwd, env=env, encoding="utf-8", errors="replace",
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, **group) as child:
        try:
            stdout, stderr = child.communicate(timeout=timeout)
        except BaseException as error:
            if os.name == "posix":
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            elif child.poll() is None:
                taskkill = Path(os.environ["SystemRoot"]) / "System32" / "taskkill.exe"
                try:
                    subprocess.run([taskkill, "/F", "/T", "/PID", str(child.pid)], timeout=5,
                                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                except (OSError, subprocess.SubprocessError):
                    child.kill()
            stdout, stderr = child.communicate()
            if isinstance(error, subprocess.TimeoutExpired):
                raise TimeoutError(f"{command[0]} timed out after {timeout}s\n{stdout}{stderr}") from error
            raise
        return subprocess.CompletedProcess(command, child.returncode, stdout, stderr)


def clean_environment():
    prefixes = ("CARGO_", "RUST", "SCCACHE_", "CCACHE_", "DYLD_", "LD_")
    native_overrides = {"CC", "CXX", "AR", "CFLAGS", "CPPFLAGS", "CXXFLAGS", "LDFLAGS"}
    return {key: value for key, value in os.environ.items()
            if not key.upper().startswith(prefixes) and key.upper() not in native_overrides}


@dataclass(frozen=True)
class Toolchain:
    cargo: Path
    rustc: Path
    host: str


@cache
def toolchain():
    channel = tomllib.loads((ROOT / "rust-toolchain.toml").read_text(encoding="utf-8"))["toolchain"]["channel"]
    rustup = shutil.which("rustup")
    if rustup is None:
        raise RuntimeError(f"rustup is required to locate the repository toolchain ({channel})")

    def read(command):
        result = run_child(command, env=clean_environment())
        if result.returncode:
            raise RuntimeError(f"{command[0]} exited {result.returncode}\n{result.stdout}{result.stderr}")
        return result.stdout.strip()

    rustc = Path(read([rustup, "which", "--toolchain", channel, "rustc"])).resolve()
    cargo = Path(read([rustup, "which", "--toolchain", channel, "cargo"])).resolve()
    if rustc.parent != cargo.parent:
        raise RuntimeError(f"Cargo and rustc are not from the same toolchain: {cargo}, {rustc}")
    host, = (line.removeprefix("host: ") for line in read([rustc, "-vV"]).splitlines() if line.startswith("host: "))
    return Toolchain(cargo, rustc, host)


@dataclass(frozen=True)
class ProbeBuild:
    directory: Path
    env: dict[str, str]
    arguments: tuple[str, ...]


def isolated_environment(directory):
    for ancestor in (directory, *directory.parents):
        for name in ("config", "config.toml"):
            config = ancestor / ".cargo" / name
            if config.exists():
                raise RuntimeError(f"Cargo configuration above the probe directory is not admitted: {config}")
    cargo_home = directory / "cargo-home"
    cargo_home.mkdir()
    source_cache = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
    # With the files that Cargo locks, or this Cargo unpacks a package while another one does the same.
    for name in ("registry", "git", ".package-cache", ".package-cache-mutate"):
        if source_cache.is_dir() and (name.startswith(".") or (source_cache / name).is_dir()):
            (cargo_home / name).symlink_to(source_cache.resolve() / name)
    env = clean_environment()
    env.update(CARGO_HOME=str(cargo_home), CARGO_BUILD_JOBS="4", CARGO_INCREMENTAL="0", CARGO_PROFILE_DEV_DEBUG="0")
    return env


def workspace_manifests(root):
    root_manifest = root / "Cargo.toml"
    workspace = tomllib.loads(root_manifest.read_text(encoding="utf-8")).get("workspace", {})
    paths = {root_manifest}
    for pattern in ("vendor/*", *workspace.get("members", [])):
        paths.update((directory / "Cargo.toml").resolve() for directory in root.glob(pattern))
    return {path for path in paths if path.is_file() and path.is_relative_to(root)}


@dataclass(frozen=True)
class ArtifactInputs:
    output_roots: tuple[Path, ...]
    allowed_manifests: set[Path]
    source_cache: Path

    def validate_package(self, event):
        manifest = Path(event["manifest_path"]).resolve()
        source = Path(event["target"]["src_path"]).resolve()
        if event["package_id"].startswith("path+"):
            allowed = manifest in self.allowed_manifests
        else:
            allowed = any(manifest.is_relative_to((self.source_cache / kind).resolve())
                          for kind in ("registry", "git") if (self.source_cache / kind).is_dir())
        if not allowed or not source.is_relative_to(manifest.parent):
            raise ValueError(f"unadmitted package input: {manifest}, {source}")

    def validate_artifact(self, path):
        if not any(path.is_relative_to(root) for root in self.output_roots):
            raise ValueError(f"artifact outside the private build: {path}")


@dataclass(frozen=True)
class Probe:
    name: str
    source: str
    code: str = "E0308"
    expected: str | None = None
    found: str | None = None


def dependencies(events, crate, *, features=None, manifest=None, inputs=None):
    """Inspect an artifact log. Only current_check_dependencies certifies this checkout."""
    if not events.is_file():
        raise ValueError(f"missing Cargo artifact log: {events}")
    if manifest is not None:
        manifest = manifest.resolve()
    directories, libraries = set(), set()
    completed = False
    for line in events.read_text(encoding="utf-8").splitlines():
        if not line.startswith("{"):
            continue
        event = json.loads(line)
        if event.get("reason") == "build-finished":
            completed = event["success"]
        if event.get("reason") != "compiler-artifact":
            continue
        if inputs is not None:
            inputs.validate_package(event)
        for filename in event["filenames"]:
            path = Path(filename).resolve()
            if inputs is not None:
                inputs.validate_artifact(path)
            if path.suffix in (".rmeta", ".rlib", ".dll", ".dylib", ".so"):
                directories.add(path.parent)
            if event["target"]["name"] == crate and not event["profile"]["test"]:
                if path.suffix in (".rmeta", ".rlib"):
                    if manifest is not None and Path(event.get("manifest_path", "")).resolve() != manifest:
                        raise ValueError(f"{crate} artifact is not from {manifest}")
                    if features is not None and (
                        event["target"]["kind"] != ["lib"] or set(event["features"]) != features
                        or event["profile"]["opt_level"] != "0"
                        or not event["profile"]["debug_assertions"] or path.suffix != ".rmeta"
                    ):
                        raise ValueError(f"{crate} artifact is not from the required dev check and features")
                    libraries.add(path)
    if not completed:
        raise ValueError(f"no successful Cargo build in {events}")
    library = {path for path in libraries if path.suffix == ".rmeta"} or libraries
    if len(library) != 1:
        raise ValueError(f"expected one normal {crate} artifact, found {sorted(library)}")
    artifact = library.pop()
    if not artifact.is_file():
        raise ValueError(f"missing {crate} artifact: {artifact}")
    arguments = ["--extern", f"{crate}={artifact}"]
    for path in sorted(directories):
        arguments.extend(("-L", f"dependency={path}"))
    return arguments


@contextmanager
def current_check_dependencies(manifest, crate, features, *, additional=(), root=ROOT, temporary_parent=None):
    """Compile the selected library in a private cache and keep it alive for the probes."""
    root = root.resolve()
    manifest = (root / manifest).resolve()
    tools = toolchain()
    with TemporaryDirectory(prefix="culprit-signature-cargo-", dir=temporary_parent) as temporary:
        directory = Path(temporary).resolve()
        env = isolated_environment(directory)
        env["RUSTC"] = str(tools.rustc)
        log = directory / "artifacts.jsonl"
        command = [
            tools.cargo, "check", "--locked", "--manifest-path", str(manifest), "--lib", "--profile", "dev",
            "--message-format=json", "--target", tools.host, "--target-dir", "target", "--config", 'build.build-dir="build"',
            # Only build scripts and macros run here. Optimizing them takes a third of the whole build.
            "--config", 'profile.dev.package."*".opt-level=0',
        ]
        for name in ("config", "config.toml"):
            config = root / ".cargo" / name
            if config.is_file():
                command += ["--config", str(config)]
        result = run_child(command, cwd=directory, env=env, timeout=BUILD_TIMEOUT)
        log.write_text(result.stdout, encoding="utf-8")
        try:
            if result.returncode:
                raise ValueError(f"Cargo check exited {result.returncode}")
            inputs = ArtifactInputs((directory / "target", directory / "build"),
                                    workspace_manifests(root), directory / "cargo-home")
            arguments = dependencies(log, crate, features=features, manifest=manifest, inputs=inputs)
            for dependency, dependency_manifest in additional:
                arguments.extend(dependencies(log, dependency, manifest=root / dependency_manifest, inputs=inputs))
        except ValueError as error:
            raise RuntimeError(f"{manifest}: {error}\n{result.stderr}{result.stdout}") from error
        yield ProbeBuild(directory, env, tuple(arguments))


def argument_span(source):
    text = source.encode()
    start_marker, end_marker = b"/*arg*/", b"/*end*/"
    if text.count(start_marker) != 1 or text.count(end_marker) != 1:
        raise ValueError("mark exactly one argument with /*arg*/ and /*end*/")
    start = text.index(start_marker) + len(start_marker)
    end = text.index(end_marker)
    argument = text[start:end]
    if not argument.strip():
        raise ValueError("mark a nonempty argument")
    return start + len(argument) - len(argument.lstrip()), start + len(argument.rstrip())


def compile_source(source, build, directory):
    path = Path(directory) / "probe.rs"
    path.write_text(source, encoding="utf-8")
    tools = toolchain()
    result = run_child(
        [tools.rustc, "--crate-type=lib", "--edition=2024", "--emit=metadata", "--error-format=json",
         "--target", tools.host, "--out-dir", directory, *(build.arguments if build else ()), str(path)],
        cwd=build.directory if build else directory, env=build.env if build else clean_environment(),
    )
    return path, result


def check_success(name, source, build=None):
    with TemporaryDirectory(prefix="culprit-signature-") as temporary:
        _, result = compile_source(source, build, temporary)
        if result.returncode:
            raise AssertionError(f"{name}: expected the admitted call to compile\n{result.stderr}")


def check(probe, build=None):
    start, end = argument_span(probe.source)
    with TemporaryDirectory(prefix="culprit-signature-") as temporary:
        path, result = compile_source(probe.source, build, temporary)
        errors = []
        try:
            for line in result.stderr.splitlines():
                item = json.loads(line)
                if item.get("level") != "error" or item["message"].startswith("aborting due to"):
                    continue
                errors.append(item)
        except json.JSONDecodeError as error:
            raise AssertionError(f"{probe.name}: unreadable rustc diagnostic\n{result.stderr}") from error
        if result.returncode == 1 and len(errors) == 1:
            error = errors[0]
            if (error.get("code") or {}).get("code") == probe.code and any(
                span["is_primary"] and span["file_name"] == str(path)
                and (span["byte_start"], span["byte_end"]) == (start, end)
                and (probe.expected is None or f"expected `{probe.expected}`" in (span.get("label") or ""))
                and (probe.found is None or f"found `{probe.found}`" in (span.get("label") or ""))
                for span in error["spans"]
            ):
                return
        raise AssertionError(
            f"{probe.name}: expected only {probe.code} at the marked argument (exit {result.returncode})\n{result.stderr}"
        )
