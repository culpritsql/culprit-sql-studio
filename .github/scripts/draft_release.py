"""Attach the verified release artifacts before assigning the real tag to a draft."""

import hashlib
import json
import mimetypes
from pathlib import Path
import signal
import subprocess
import sys
import uuid


def gh(*args):
    return subprocess.check_output(["gh", *args], text=True)


def paginated(endpoint):
    pages = json.loads(gh("api", endpoint, "--paginate", "--slurp"))
    return [item for page in pages for item in page]


def upload_files(upload_url, directory):
    endpoint = upload_url.partition("{")[0]
    for path in sorted(directory.iterdir()):
        media_type = mimetypes.guess_type(path.name)[0] or "application/octet-stream"
        gh("api", endpoint, "--method", "POST", "--input", path, "-f", f"name={path.name}",
           "-H", f"Content-Type: {media_type}", "--silent")


def verify_pair(assets, expected):
    for name, digest in expected.items():
        matches = [(asset["state"], asset.get("digest")) for asset in assets if asset["name"] == name]
        if matches != [("uploaded", digest)]:
            raise ValueError(f"Expected one completed upload of {name} with the locally verified SHA-256")


def discard_if_still_pending(draft_endpoint, pending_tag):
    try:
        current = json.loads(gh("api", draft_endpoint))
        if current["draft"] and current["tag_name"] == pending_tag:
            gh("api", draft_endpoint, "--method", "DELETE")
    except Exception as error:
        raise RuntimeError(f"Could not confirm cleanup. Inspect temporary draft {pending_tag} ({draft_endpoint}).") from error


def confirm_tag_change(draft_endpoint, tag, expected):
    observed_tag = "unknown"
    try:
        current = json.loads(gh("api", draft_endpoint))
        observed_tag = current["tag_name"]
        if not current["draft"] or observed_tag != tag:
            raise ValueError(f"Expected a draft under {tag}.")
        verify_pair(current["assets"], expected)
        return current["html_url"]
    except Exception as error:
        raise RuntimeError(
            f"Could not confirm the tag change for {draft_endpoint} (last observed tag: {observed_tag}). "
            f"Check the draft status, the current tag against {tag}, and both asset digests against "
            "the locally verified manifest and signature before publishing or retrying."
        ) from error


def draft_release(assets, tag, repository, notes, verified):
    expected = {name: "sha256:" + hashlib.sha256((verified / name).read_bytes()).hexdigest()
                for name in ("SHA256SUMS.txt", "SHA256SUMS.txt.sig")}
    endpoint = f"repos/{repository}/releases"
    gh("api", f"repos/{repository}/git/ref/tags/{tag}", "--silent")
    if any(release["tag_name"] == tag for release in paginated(endpoint)):
        raise ValueError(f"A release already owns the requested tag for {tag}")
    generated = gh("api", f"{endpoint}/generate-notes", "-f", f"tag_name={tag}", "--jq", ".body")
    body = notes.with_name("draft-notes.md")
    body.write_text(f"{notes.read_text().rstrip()}\n\n{generated}")

    pending_tag = f"culprit-upload-{uuid.uuid4()}"
    print(f"Preparing {tag} in temporary draft {pending_tag}", flush=True)
    draft = json.loads(gh("api", endpoint, "-f", f"tag_name={pending_tag}", "-F", "draft=true",
                          "-f", f"name=Preparing {tag}"))
    release_id = draft.get("id")
    if type(release_id) is not int or release_id <= 0:
        raise ValueError(f"Create returned no release ID. Inspect temporary draft {pending_tag}.")
    draft_endpoint = f"{endpoint}/{release_id}"
    try:
        upload_files(draft["upload_url"], assets)
        verify_pair(paginated(f"{draft_endpoint}/assets"), expected)
    except BaseException:
        discard_if_still_pending(draft_endpoint, pending_tag)
        raise

    # Keep the PATCH outside cleanup. It can still land after recovery reads the temporary tag.
    try:
        url = gh("api", draft_endpoint, "--method", "PATCH", "-f", f"tag_name={tag}",
                 "-f", f"name=Culprit SQL Studio {tag.removeprefix('v')}", "-F", f"body=@{body}", "--jq", ".html_url")
    except BaseException:
        url = confirm_tag_change(draft_endpoint, tag, expected)
    print(f"Draft ready: {url.strip()}")


def cancel(signum, _frame):
    raise SystemExit(128 + signum)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, cancel)
    assets, tag, repository, notes, verified = sys.argv[1:]
    draft_release(Path(assets), tag, repository, Path(notes), Path(verified))
