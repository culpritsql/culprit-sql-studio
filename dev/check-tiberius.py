"""Verify the temporary Tiberius patch against the exact published source archive."""
import argparse
import difflib
import hashlib
import io
from pathlib import Path
import tarfile
import urllib.request

DRIVER = Path(__file__).resolve().parents[1] / "vendor" / "tiberius"
PACKAGE = "tiberius-0.13.0"
ARCHIVE_SHA256 = "e07324791de2bdaed058af4aa433a0b5ec5c0beac407a9797419c19805df2415"
INCLUDED = {"src", "tests", "examples", "Cargo.toml", "Cargo.toml.orig", "README.md",
            "LICENSE-MIT.txt", "LICENSE-APACHE.txt"}
# Only these files differ. vendor/README.md says how.
PATCHED = {
    "src/client/connection.rs": "50336a8d23aeb201e76e141d50b2b4cba9631f1fcb61976441c2ac1707115d34",
    "src/tds/stream/token.rs": "05e0563e9d119880f744407c6b0497cd482f905ae09ad0769f30f6a6d22a29e2",
    "tests/query.rs": "884a6b4e0684c94e7970c71c5c98ea757e315efee1ad84fbf687030ace98a4b5",
}


def published_files(archive):
    if hashlib.sha256(archive).hexdigest() != ARCHIVE_SHA256:
        raise SystemExit("Tiberius archive differs from the original crates.io checksum")
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as package:
        for member in package:
            path = Path(member.name).relative_to(PACKAGE)
            if member.isfile() and path.parts[0] in INCLUDED:
                yield path.as_posix(), package.extractfile(member).read()


def verify(archive, show_diff):
    published = dict(published_files(archive))
    tracked = {p.relative_to(DRIVER).as_posix() for p in DRIVER.rglob("*") if p.is_file()}
    if tracked != published.keys():
        raise SystemExit(f"Tiberius file set changed: {sorted(tracked ^ published.keys())}")
    for name, original in published.items():
        path = DRIVER / name
        source = path.read_bytes()
        expected = PATCHED.get(name, hashlib.sha256(original).hexdigest())
        if path.is_symlink() or hashlib.sha256(source).hexdigest() != expected:
            raise SystemExit(f"Unexpected Tiberius change in {name}")
        if show_diff and source != original:
            print("".join(difflib.unified_diff(
                original.decode().splitlines(True), source.decode().splitlines(True), "a/" + name, "b/" + name,
            )), end="")
    print(f"Verified {PACKAGE} and its cancellation patch across {len(published)} files")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, help="Local copy of the published .crate file")
    parser.add_argument("--diff", action="store_true", help="Print changes from the published crate")
    args = parser.parse_args()
    if args.archive:
        verify(args.archive.read_bytes(), args.diff)
    else:
        with urllib.request.urlopen(f"https://static.crates.io/crates/tiberius/{PACKAGE}.crate", timeout=60) as response:
            verify(response.read(), args.diff)
