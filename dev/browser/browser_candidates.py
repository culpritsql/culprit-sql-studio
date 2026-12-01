"""Pack the staged public browser candidates and bind the consumer archives to their receipts."""
import hashlib
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile

from .browser_release import candidate_digest
from .stage_plan_viewer_repo import stage_repository as stage_viewer
from .stage_wasm_repo import stage_repository as stage_plans

PACKAGES = {"plans": stage_plans, "plan-viewer": stage_viewer}


def pack_candidate(stage, expected_digest, destination):
    destination.parent.mkdir(parents=True, exist_ok=True)
    metadata = subprocess.check_output(
        ["npm", "pack", "--json", "--ignore-scripts", "--pack-destination", destination.parent],
        cwd=stage, text=True)
    packed = destination.parent / json.loads(metadata)[0]["filename"]
    with tempfile.TemporaryDirectory(dir=destination.parent) as tmp:
        with tarfile.open(packed) as archive:
            expected_files = {"package/package.json", "package/README.md", "package/LICENSE"}
            expected_files.update(f"package/{p.relative_to(stage).as_posix()}" for p in (stage / "pkg").rglob("*") if p.is_file())
            members = archive.getmembers()
            if (not all(m.isfile() for m in members) or len(members) != len(expected_files)
                    or {m.name for m in members} != expected_files):
                raise ValueError(f"{packed.name}: packed file inventory disagrees with public stage")
            archive.extractall(tmp, filter="data")
        if candidate_digest(Path(tmp) / "package") != expected_digest:
            raise ValueError(f"{packed.name}: packed payload disagrees with verified stage {expected_digest}")
    packed.rename(destination)
    return hashlib.sha256(destination.read_bytes()).hexdigest()


def pack_candidates(work, destination, receipts):
    digests = {}
    for name, stage in PACKAGES.items():
        candidate = work / name
        if name in receipts:
            # The surface check owns this stage. Reuse its original digest even if its sources changed.
            expected = receipts[name]["candidate_sha256"]
        else:
            # Local checks, and the companion package of a single-package publish call.
            stage(candidate, include_workflows=False)
            expected = candidate_digest(candidate)
        digests[name] = pack_candidate(candidate, expected, destination / f"{name}.tgz")
    return digests
