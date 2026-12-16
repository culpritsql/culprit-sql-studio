import { expect, test } from "bun:test";
import { sameArchive, workspaceOf } from "./store";
import { environmentLabel } from "./environments";

const alpha = { name: "Alpha", revision: "a".repeat(64) };

test("an open archive is the workspace, even with a connection kept behind it", () => {
  expect(workspaceOf({ view: "archives", active: "pg-demo", archive: alpha })).toEqual({ kind: "archive", archive: alpha });
  // Plans and the Connections home leave the workspace as it was.
  expect(workspaceOf({ view: "plans", active: "pg-demo", archive: alpha })).toEqual({ kind: "archive", archive: alpha });
  expect(workspaceOf({ view: "connections", active: "pg-demo", archive: alpha })).toEqual({ kind: "archive", archive: alpha });
});

test("the archives list is an archive workspace with no archive open", () => {
  expect(workspaceOf({ view: "archives", active: "pg-demo", archive: null })).toEqual({ kind: "archive", archive: null });
});

test("without an archive the open connection is the workspace, or nothing yet", () => {
  expect(workspaceOf({ view: "dashboard", active: "pg-demo", archive: null })).toEqual({ kind: "connection", name: "pg-demo" });
  expect(workspaceOf({ view: "plans", active: null, archive: null })).toEqual({ kind: "none" });
});

test("archives are the same only at the same saved revision", () => {
  expect(sameArchive(alpha, { ...alpha })).toBe(true);
  expect(sameArchive(alpha, { ...alpha, revision: "b".repeat(64) })).toBe(false);
  expect(sameArchive(alpha, null)).toBe(false);
  expect(sameArchive(null, null)).toBe(false);
});

test("an environment has one name everywhere it is shown", () => {
  expect(environmentLabel("production")).toBe("Production");
  expect(environmentLabel("staging")).toBe("Staging");
});
