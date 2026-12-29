"""Verify the patched packages in vendor/ against the exact published source archives. vendor/README.md explains each patch."""
import argparse
import difflib
import hashlib
import io
from pathlib import Path
import tarfile
from typing import NamedTuple
import urllib.request

VENDOR = Path(__file__).resolve().parents[1] / "vendor"
# Everything else in an archive belongs to the package's own repository.
INCLUDED = ("src/", "tests/", "examples/", "Cargo.toml", "README.md", "LICENSE-")


class Package(NamedTuple):
    version: str
    archive: str  # Its checksum on crates.io.
    patched: dict[str, str]  # Only these files differ.


PACKAGES = {
    "async-trait": Package("0.1.95", "1e479a42d1e9018dfd6bc42c7c719078ec5a9f697a53520cbdf076569af6fcf9", {
        "src/expand.rs": "e886dffe863d5c9e06dafe2c88d587a4badd0dd4e49387520a7c79b68f3bb0bc",
        "src/lifetime.rs": "5a1ac38ac11f1503aa6fa7998dd5a0e5b17c874b7718fdc6503eb6659d154779",
        "tests/test.rs": "f397e1dbdad01037e6a31273f14b3695a8b8a4578ad403396aa81a5725719c9e",
    }),
    "tiberius": Package("0.13.0", "e07324791de2bdaed058af4aa433a0b5ec5c0beac407a9797419c19805df2415", {
        "src/client/connection.rs": "50336a8d23aeb201e76e141d50b2b4cba9631f1fcb61976441c2ac1707115d34",
        "src/tds/stream/token.rs": "05e0563e9d119880f744407c6b0497cd482f905ae09ad0769f30f6a6d22a29e2",
        "tests/query.rs": "884a6b4e0684c94e7970c71c5c98ea757e315efee1ad84fbf687030ace98a4b5",
    }),
}


def published_files(name, archive):
    if hashlib.sha256(archive).hexdigest() != PACKAGES[name].archive:
        raise SystemExit(f"The {name} archive differs from the original crates.io checksum")
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as package:
        for member in package:
            path = Path(member.name).relative_to(f"{name}-{PACKAGES[name].version}").as_posix()
            if member.isfile() and path.startswith(INCLUDED):
                yield path, package.extractfile(member).read()


def verify(name, archive, show_diff):
    folder, published = VENDOR / name, dict(published_files(name, archive))
    tracked = {p.relative_to(folder).as_posix() for p in folder.rglob("*") if p.is_file()}
    if tracked != published.keys():
        raise SystemExit(f"The file set of {name} changed: {sorted(tracked ^ published.keys())}")
    for file, original in published.items():
        source = (folder / file).read_bytes()
        expected = PACKAGES[name].patched.get(file, hashlib.sha256(original).hexdigest())
        if (folder / file).is_symlink() or hashlib.sha256(source).hexdigest() != expected:
            raise SystemExit(f"Unexpected change in {name}/{file}")
        if show_diff and source != original:
            before, after = original.decode().splitlines(True), source.decode().splitlines(True)
            print("".join(difflib.unified_diff(before, after, "a/" + file, "b/" + file)), end="")
    print(f"Verified {name} {PACKAGES[name].version} and its patch across {len(published)} files")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archives", type=Path, help="Folder with local copies of the published .crate files")
    parser.add_argument("--diff", action="store_true", help="Print changes from the published packages")
    args = parser.parse_args()
    if unknown := {p.name for p in VENDOR.iterdir() if p.is_dir()} ^ PACKAGES.keys():
        raise SystemExit(f"vendor/ and this list differ: {sorted(unknown)}")
    source = args.archives.resolve().as_uri() if args.archives else "https://static.crates.io/crates"
    for name, package in PACKAGES.items():
        folder = source if args.archives else f"{source}/{name}"
        with urllib.request.urlopen(f"{folder}/{name}-{package.version}.crate", timeout=60) as response:
            verify(name, response.read(), args.diff)
