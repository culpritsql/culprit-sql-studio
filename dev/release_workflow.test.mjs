import { expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const workflow = Bun.YAML.parse(await Bun.file(new URL("../.github/workflows/release.yml", import.meta.url)).text());
const publish = workflow.jobs.publish;
const steps = publish.steps;
const sign = steps.findIndex((step) => step.run?.includes("tauri signer sign"));
const verify = steps.findIndex((step) => step.run?.includes("minisign -V"));
const draft = steps.findIndex((step) => step.name === "Create the draft release");

test("a tagged draft requires a signed checksum list verified against the updater key", () => {
  expect(sign).toBeGreaterThanOrEqual(0);
  expect(verify).toBeGreaterThan(sign);
  expect(draft).toBeGreaterThan(verify);
  expect(publish.if).toBe("needs.source.outputs.tag != ''");
  expect(publish.environment).toBe("release");
  for (const index of [sign, verify, draft]) {
    expect(steps[index].if).toBeUndefined();
    expect(steps[index]["continue-on-error"]).toBeUndefined();
    expect(steps[index].run).toContain("set -euo pipefail");
  }
  expect(steps[sign].env.TAURI_SIGNING_PRIVATE_KEY).toBe("${{ secrets.TAURI_SIGNING_PRIVATE_KEY }}");
  expect(steps[sign].env.TAURI_SIGNING_PRIVATE_KEY_PASSWORD).toBe("${{ secrets.TAURI_SIGNING_PRIVATE_KEY_PASSWORD }}");
  expect(steps[sign].run).toMatch(/sha256sum .* > SHA256SUMS\.txt[\s\S]+tauri signer sign/);
  expect(steps[sign].run).toContain('tauri signer sign --app-version "${TAG#v}" out/SHA256SUMS.txt');
  expect(steps[verify].run).toContain(".plugins.updater.pubkey");
  expect(steps[verify].run).toContain("SHA256SUMS.txt.sig");
  expect(steps[draft].run).toContain(".release-tools/.github/scripts/draft_release.py");
  expect(steps[verify].run).toContain('minisign -Vm "$verified/SHA256SUMS.txt"');
  expect(steps[draft].run).toContain('"$RUNNER_TEMP/verified-checksums"');
});

function withDraftUpload(mode, check) {
  const directory = mkdtempSync(join(tmpdir(), "culprit-upload-"));
  try {
    mkdirSync(join(directory, "out"));
    mkdirSync(join(directory, "verified-checksums"));
    for (const name of ["SHA256SUMS.txt", "SHA256SUMS.txt.sig", "culprit-cli-linux-x86_64"]) {
      writeFileSync(join(directory, "out", name), `fixture ${name}\n`);
      if (name.startsWith("SHA256SUMS")) {
        writeFileSync(join(directory, "verified-checksums", name), `fixture ${name}\n`);
      }
    }
    if (mode === "changed-locally") writeFileSync(join(directory, "out/SHA256SUMS.txt"), "changed after verification\n");
    const previous = { id: 77, draft: true, tag_name: mode === "existing-tag" ? "v1.2.3" : "another-tag", assets: [] };
    writeFileSync(join(directory, "existing.json"), JSON.stringify(previous));
    writeFileSync(join(directory, "notes.md"), "Fixture notes\n");
    symlinkSync(new URL("../", import.meta.url), join(directory, ".release-tools"));
    symlinkSync(new URL("./fixtures/release-client.py", import.meta.url), join(directory, "gh"));
    const result = Bun.spawnSync(["bash", "-c", steps[draft].run], {
      cwd: directory,
      env: {
        PATH: directory + ":" + process.env.PATH,
        TAG: "v1.2.3",
        GITHUB_REPOSITORY: "fixture/project",
        RUNNER_TEMP: directory,
        RELEASE_TEST_MODE: mode,
      },
    });
    const state = (name) => {
      const path = join(directory, name + ".json");
      return existsSync(path) ? JSON.parse(readFileSync(path, "utf8")) : null;
    };
    expect(state("existing")).toEqual(previous);
    const calls = readFileSync(join(directory, "calls.jsonl"), "utf8").trimEnd().split("\n").map(line => JSON.parse(line));
    check(result, state, calls);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

test("a failed signature upload leaves no draft from this run", () => {
  withDraftUpload("failed-signature", (result, state) => {
    expect(result.exitCode).not.toBe(0);
    expect(result.stderr.toString()).toContain("fixture signature upload failed");
    expect(state("owned")).toBeNull();
  });
});

for (const mode of ["missing-SHA256SUMS.txt.sig", "changed-SHA256SUMS.txt.sig", "changed-SHA256SUMS.txt", "changed-locally",
  "missing-digest-SHA256SUMS.txt.sig", "duplicate-SHA256SUMS.txt", "unfinished-SHA256SUMS.txt.sig"]) {
  test(`an incomplete or changed uploaded pair is discarded (${mode})`, () => {
    withDraftUpload(mode, (result, state, calls) => {
      expect(result.exitCode).not.toBe(0);
      expect(result.stderr.toString()).toContain("SHA256SUMS.txt");
      expect(state("owned")).toBeNull();
      expect(calls.some(args => args.includes("PATCH"))).toBe(false);
    });
  });
}

function temporaryTagFrom(calls) {
  const create = calls.find(args => args.includes("draft=true"));
  return create.find(arg => arg.startsWith("tag_name=")).slice("tag_name=".length);
}

for (const mode of ["no-create-id", "lost-create-response"]) {
  test(`all drafts survive when creation returns no ID (${mode})`, () => {
    withDraftUpload(mode, (result, state, calls) => {
      expect(result.exitCode).not.toBe(0);
      expect(calls.at(-1)).toContain("draft=true");
      const temporaryTag = temporaryTagFrom(calls);
      expect(state("foreign")).toMatchObject({ id: 88, draft: true, tag_name: temporaryTag });
      expect(result.stdout.toString()).toContain(temporaryTag);
      if (mode === "lost-create-response") {
        expect(state("owned")).toMatchObject({ id: 101, draft: true, tag_name: temporaryTag });
      } else {
        expect(state("owned")).toBeNull();
      }
      expect(calls.some(args => args.includes("DELETE"))).toBe(false);
    });
  });
}

test("a draft that already owns the release tag is preserved", () => {
  withDraftUpload("existing-tag", (result, state) => {
    expect(result.exitCode).not.toBe(0);
    expect(result.stderr.toString()).toContain("already owns the requested tag");
    expect(state("owned")).toBeNull();
  });
});

const draftEndpoint = "repos/fixture/project/releases/101";
const readsOfDraft = calls => calls.filter(args => args[1] === draftEndpoint && !args.includes("--method"));

for (const mode of ["success", "retag-applied-response-lost"]) {
  test(`the verified tagged draft succeeds and reports its URL (${mode})`, () => {
    withDraftUpload(mode, (result, state, calls) => {
      expect(result.exitCode).toBe(0);
      const release = state("owned");
      expect(release).toMatchObject({
        id: 101, draft: true, tag_name: "v1.2.3", name: "Culprit SQL Studio 1.2.3",
        body: "Fixture notes\n\nGenerated notes\n",
      });
      expect(release.assets.map(asset => asset.name)).toEqual(["SHA256SUMS.txt", "SHA256SUMS.txt.sig", "culprit-cli-linux-x86_64"]);
      expect(result.stdout.toString()).toContain(release.html_url);
      expect(calls.filter(args => args[1] === draftEndpoint + "/assets")).toHaveLength(1);
      expect(readsOfDraft(calls)).toHaveLength(mode === "success" ? 0 : 1);
    });
  });
}

function expectRetagFailure(result, calls, observedTag) {
  expect(result.exitCode).not.toBe(0);
  const patch = calls.findIndex(args => args[1] === draftEndpoint && args.includes("PATCH"));
  expect(patch).toBeGreaterThanOrEqual(0);
  expect(calls.slice(patch + 1)).toEqual([["api", draftEndpoint]]);
  const message = result.stderr.toString();
  expect(message).toContain("101");
  expect(message).toContain(`last observed tag: ${observedTag}`);
  expect(message).toContain("Check the draft status");
}

for (const mode of ["retag-not-applied", "retag-applied-after-read", "retag-read-failed"]) {
  test(`an unconfirmed tag change leaves the draft in place (${mode})`, () => {
    withDraftUpload(mode, (result, state, calls) => {
      const temporaryTag = temporaryTagFrom(calls);
      expectRetagFailure(result, calls, mode === "retag-read-failed" ? "unknown" : temporaryTag);
      const finalTag = mode === "retag-applied-after-read" ? "v1.2.3" : temporaryTag;
      expect(state("owned")).toMatchObject({ id: 101, draft: true, tag_name: finalTag });
    });
  });
}

test("a real tag with a different digest cannot confirm a lost PATCH", () => {
  withDraftUpload("retag-pair-changed", (result, state, calls) => {
    expectRetagFailure(result, calls, "v1.2.3");
    const release = state("owned");
    expect(release.tag_name).toBe("v1.2.3");
    const checksumFile = release.assets.find(asset => asset.name === "SHA256SUMS.txt");
    expect(checksumFile).toMatchObject({ state: "uploaded", digest: expect.stringMatching(/^sha256:[0-9a-f]{64}$/) });
    const expectedDigest = createHash("sha256").update("fixture SHA256SUMS.txt\n").digest("hex");
    expect(checksumFile.digest).not.toBe("sha256:" + expectedDigest);
  });
});

test("tag-change recovery preserves a release published under the temporary tag", () => {
  withDraftUpload("published-pending-tag", (result, state, calls) => {
    expectRetagFailure(result, calls, state("owned").tag_name);
    expect(state("owned").draft).toBe(false);
  });
});

test("a cleanup failure identifies the remaining temporary draft and its ID", () => {
  withDraftUpload("cleanup-failed", (result, state) => {
    expect(result.exitCode).not.toBe(0);
    expect(result.stderr.toString()).toContain(state("owned").tag_name);
    expect(result.stderr.toString()).toContain(draftEndpoint);
  });
});

test("the signing step fails immediately when its release key is unavailable", () => {
  const result = Bun.spawnSync(["bash", "-c", steps[sign].run], {
    env: { TAG: "v1.2.3", TAURI_SIGNING_PRIVATE_KEY: "" },
  });
  expect(result.exitCode).not.toBe(0);
  expect(result.stderr.toString()).toContain("TAURI_SIGNING_PRIVATE_KEY");
});

test("the verification step fails when the checksum signature is missing", () => {
  const directory = mkdtempSync(join(tmpdir(), "culprit-release-"));
  try {
    mkdirSync(join(directory, "out"));
    writeFileSync(join(directory, "out/SHA256SUMS.txt"), "fixture checksums\n");
    const result = Bun.spawnSync(["bash", "-c", steps[verify].run], {
      cwd: directory,
      env: { RUNNER_TEMP: directory },
    });
    expect(result.exitCode).not.toBe(0);
    expect(result.stderr.toString()).toContain("out/SHA256SUMS.txt.sig");
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});
