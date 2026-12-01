#!/usr/bin/env python3
"""Offline gh stand-in for release_workflow.test.mjs. State files represent remote releases."""
import hashlib
import json
import os
from pathlib import Path
import sys

root = Path(os.environ["RUNNER_TEMP"])
owned = root / "owned.json"
existing = root / "existing.json"
foreign = root / "foreign.json"
pending_patch = root / "pending-patch.json"
mode = os.environ["RELEASE_TEST_MODE"]
args = sys.argv[1:]
assert args[0] == "api"
route = args[1]
endpoint = "repos/fixture/project/releases"
upload_url = "https://uploads.github.com/repos/fixture/project/releases/101/assets"
tag = "v1.2.3"

with (root / "calls.jsonl").open("a") as log:
    print(json.dumps(args), file=log)


def field(name):
    return next(arg.split("=", 1)[1] for arg in args if arg.startswith(name + "="))


if route == "repos/fixture/project/git/ref/tags/" + tag:
    pass
elif route == endpoint and "--paginate" in args:
    assert "--slurp" in args
    print(json.dumps([[json.loads(path.read_text())] for path in (existing, foreign, owned) if path.exists()]))
elif route == endpoint + "/generate-notes":
    assert field("tag_name") == tag
    print("Generated notes")
elif route == endpoint and "draft=true" in args:
    draft = {"id": 101, "draft": True, "tag_name": field("tag_name"), "assets": [],
             "html_url": "https://github.com/fixture/project/releases/tag/untagged-owned"}
    if mode in ("no-create-id", "lost-create-response"):
        # A concurrent writer creates a draft with the same temporary tag after the preflight.
        foreign.write_text(json.dumps({**draft, "id": 88, "html_url": "https://github.com/fixture/project/releases/tag/untagged-foreign"}))
        if mode == "lost-create-response":
            owned.write_text(json.dumps(draft))
            sys.exit("fixture create response lost")
        print("{}")
    else:
        owned.write_text(json.dumps(draft))
        print(json.dumps({**draft, "upload_url": upload_url + "{?name,label}"}))
elif route == upload_url:
    path = Path(args[args.index("--input") + 1])
    assert field("name") == path.name and "POST" in args
    draft = json.loads(owned.read_text())
    assert draft["tag_name"] != tag and draft["draft"]
    if path.name == "SHA256SUMS.txt.sig" and mode in ("failed-signature", "cleanup-failed"):
        sys.exit("fixture signature upload failed")
    data = b"changed" if mode == "changed-" + path.name else path.read_bytes()
    asset = {"name": path.name, "state": "uploaded", "digest": "sha256:" + hashlib.sha256(data).hexdigest()}
    if mode == "missing-digest-" + path.name:
        del asset["digest"]
    if mode == "unfinished-" + path.name:
        asset["state"] = "starter"
    if mode == "duplicate-" + path.name:
        draft["assets"].append(asset)
    if mode != "missing-" + path.name:
        draft["assets"].append(asset)
    owned.write_text(json.dumps(draft))
elif route == endpoint + "/101/assets":
    assert "--paginate" in args and "--slurp" in args
    print(json.dumps([[asset] for asset in json.loads(owned.read_text())["assets"]]))
elif route in (endpoint + "/101", endpoint + "/77", endpoint + "/88"):
    path = {"101": owned, "77": existing, "88": foreign}[route.rsplit("/", 1)[1]]
    draft = json.loads(path.read_text())
    if "--method" not in args:
        if mode == "retag-read-failed":
            sys.exit("fixture release read failed")
        print(json.dumps(draft))
        if pending_patch.exists():
            # The GET saw the old tag. Commit the in-flight PATCH before the next request.
            pending_patch.replace(path)
    elif "DELETE" in args:
        if mode == "cleanup-failed":
            sys.exit("fixture cleanup failed")
        path.unlink()
    elif "PATCH" in args:
        if mode in ("retag-not-applied", "retag-read-failed"):
            sys.exit("fixture PATCH response lost")
        if mode == "published-pending-tag":
            path.write_text(json.dumps({**draft, "draft": False}))
            sys.exit("fixture release published by another writer")
        draft.update(tag_name=field("tag_name"), name=field("name"), body=Path(field("body")[1:]).read_text())
        if mode == "retag-applied-after-read":
            pending_patch.write_text(json.dumps(draft))
            sys.exit("fixture PATCH response lost")
        if mode == "retag-pair-changed":
            draft["assets"][0]["digest"] = "sha256:" + hashlib.sha256(b"changed after PATCH").hexdigest()
        path.write_text(json.dumps(draft))
        if mode in ("retag-applied-response-lost", "retag-pair-changed"):
            sys.exit("fixture PATCH response lost")
        assert args[args.index("--jq") + 1] == ".html_url"
        print(draft["html_url"])
    else:
        sys.exit(f"unexpected draft operation: {args}")
else:
    sys.exit(f"unexpected release command: {args}")
