import { expect, test } from "bun:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import type { FileIo } from "../gen/FileIo";
import type { Report } from "../gen/Report";
import type { TileStatus } from "../gen/TileStatus";
import { StorageLatency } from "../components/BeyondTime";
import { partial } from "../test/fixtures";
import { commonIoContext, fileIoKey, ioContext, recordedIoDetails } from "./file-io";
import { t } from "./i18n";

function file(name: string, extra: Partial<FileIo> = {}): FileIo {
  return {
    name, kind: "data", database: "shop", context: { read: "storage-operation", write: "storage-operation", replica_id: null },
    reads: 1000, read_ms: 1000, read_bytes: 8192000, writes: 0, write_ms: null, write_bytes: null,
    scope: "database", stats_reset: "2026-11-12T10:00:00Z", write_operation: "write", ...extra,
  };
}

const reportSaying = (text: string, status: TileStatus = "info") => partial<Report>({ findings: [], summary: { storage: { status, text } } });

test("the storage panel says what the report says, whatever the files would average", () => {
  const files = [file("few", { reads: 200, read_ms: 400 }), file("slow", { reads: 1000, read_ms: 900_000 })];
  for (const status of ["info", "unavailable", "watch", "bad"] as const) {
    const markup = renderToStaticMarkup(createElement(StorageLatency, { files, engine: "mssql", report: reportSaying("What the checks decided.", status) }));
    expect(markup).toContain(`<p class="beyond-lead ${status}">What the checks decided.</p>`);
  }
  const silent = renderToStaticMarkup(createElement(StorageLatency, { files, engine: "mssql", report: partial<Report>({ findings: [], summary: { storage: null } }) }));
  expect(silent).toContain("few");
  expect(silent).not.toContain("beyond-lead");
  // A finding's page has already said it: the table is its evidence.
  const evidence = renderToStaticMarkup(createElement(StorageLatency, { files, engine: "mssql", report: reportSaying("What the checks decided."), compact: true }));
  expect(evidence).toContain("few");
  expect(evidence).not.toContain("beyond-lead");
});

test("the storage panel says how many files it doesn't show", () => {
  const files = Array.from({ length: 13 }, (_, n) => file(`file-${n}`));
  const panel = (props: object) => renderToStaticMarkup(createElement(StorageLatency, { files, engine: "mssql", report: reportSaying("Said."), ...props }));
  const said = (shown: number, total: number) => t("ui.beyond_time.storage.shown", { shown: String(shown), total: String(total) });
  expect(panel({})).toContain(said(12, 13));
  expect(panel({ compact: true })).toContain(said(8, 13));
  expect(panel({ unlisted: [{ files: 2, total: file("") }, { files: 3, total: file("", { kind: "log" }) }] })).toContain(said(12, 18));
  expect(panel({ files: files.slice(0, 12) })).not.toContain("Showing");
});

test("a storage row's identity includes the full native context", () => {
  const write = file("log", { kind: "log", writes: 1000, write_ms: 2000 });
  const flush = { ...write, write_operation: "flush" as const };
  expect(fileIoKey(write)).not.toBe(fileIoKey(flush));
  expect(fileIoKey(write)).not.toBe(fileIoKey({ ...write, context: { ...write.context, replica_id: "replica-b" } }));
  expect(fileIoKey(write)).toBe(fileIoKey({ ...write, writes: 2000, write_ms: 4000 }));
});

test("The storage UI retains cache, remote, simulated and replica evidence", () => {
  const report = reportSaying("One sentence.");
  for (const native of [
    file("cache", { kind: "other", context: { read: "cache-page", write: "unknown", replica_id: null } }),
    file("remote", { context: { read: "page-server-response", write: "simulated", replica_id: "7" } }),
    file("log-service", { kind: "log", reads: 0, read_ms: null, writes: 1000, write_ms: 2000, context: { read: "unknown", write: "log-service-write", replica_id: "8" } }),
    file("secondary-log", { kind: "log", reads: 0, read_ms: null, writes: 1000, write_ms: 2000, context: { read: "unknown", write: "replica-log-accounting", replica_id: "9" } }),
  ]) {
    const markup = renderToStaticMarkup(createElement(StorageLatency, { files: [native], engine: "mssql", report }));
    expect(markup).toContain(native.name);
    expect(markup).toContain(t("core.io.accounting", { accounting: native.context.read }));
    expect(markup).toContain(t("core.io.accounting", { accounting: native.context.write }));
    const replica = native.context.replica_id;
    expect(ioContext(native.context)).toContain(replica == null ? t("core.io.accounting", { accounting: native.context.read }) : t("core.io.replica", { replica }));
  }
  const writes = file("log-write", { kind: "log", writes: 1000, write_ms: 2000 });
  const flushes = file("log-flush", { kind: "log", writes: 1000, write_ms: 3000, write_operation: "flush" });
  const mixed = renderToStaticMarkup(createElement(StorageLatency, { files: [writes, flushes], engine: "mssql", report }));
  expect(mixed).toContain(writes.name);
  expect(mixed).toContain(flushes.name);
});

test("Native file facts preserve exact integers and remain separate from missing metadata", () => {
  const original = file("data");
  const native = file("data", {
    queued_read_ms: "9007199254740993", queued_write_ms: "0",
    logical_size: { kind: "bytes", bytes: "0" }, maximum_size: { kind: "unlimited" },
  });
  const details = recordedIoDetails(native);
  expect(details).toContain(t("core.io.recorded.governance", { direction: "read", milliseconds: "9007199254740993" }));
  expect(details).toContain(t("core.io.recorded.governance", { direction: "write", milliseconds: "0" }));
  expect(details).toContain(t("core.io.recorded.logical_bytes", { bytes: "0" }));
  expect(details).toContain(t("core.io.recorded.maximum_unlimited"));
  expect(recordedIoDetails(original)).toEqual([]);
  expect(fileIoKey(native)).toEqual(fileIoKey(original));
  expect(recordedIoDetails(file("data", { logical_size: { kind: "not-applicable" }, maximum_size: { kind: "no-growth" } })))
    .toEqual([t("core.io.recorded.logical_not_applicable"), t("core.io.recorded.maximum_no_growth")]);
});

test("Storage keeps recorded file facts inside a collapsed list and omits a disclosure for unavailable facts", () => {
  const report = reportSaying("One sentence.");
  const native = file("data", { queued_read_ms: "9007199254740993", maximum_size: { kind: "bytes", bytes: "67108864" } });
  const markup = renderToStaticMarkup(createElement(StorageLatency, { files: [native], engine: "mssql", report }));
  expect(markup).toContain('class="io-facts"');
  expect(markup).toContain(`<summary>${t("ui.beyond_time.storage.native_facts")}</summary>`);
  expect(markup).toContain("<ul><li>");
  expect(markup).toContain("9007199254740993");
  expect(markup).toContain("67108864");
  expect(markup).not.toMatch(/<details\b[^>]*\bopen(?:[ =>])/);
  const unavailable = renderToStaticMarkup(createElement(StorageLatency, { files: [file("unknown")], engine: "mssql", report }));
  expect(unavailable).not.toContain('class="io-facts"');
});

test("a storage table states the accounting most files share once and names only the files that differ", () => {
  const plain = { read: "storage-operation", write: "storage-operation", replica_id: null } as const;
  const cache = { read: "cache-page", write: "unknown", replica_id: null } as const;
  const files = [file("a", { context: plain }), file("b", { context: cache }), file("c", { context: { ...plain } })];
  expect(commonIoContext(files)).toEqual(plain);
  expect(commonIoContext([])).toBeNull();
  const markup = renderToStaticMarkup(createElement(StorageLatency, { files, engine: "mssql", report: reportSaying("One sentence.") }));
  expect(markup.split(ioContext(plain)).length - 1).toBe(1);
  expect(markup).toContain(ioContext(cache));
});

test("a storage table that shows only some files says how many there are", () => {
  const files = (length: number) => Array.from({ length }, (_, index) => file(`file-${index}`));
  const markup = (length: number, compact: boolean) =>
    renderToStaticMarkup(createElement(StorageLatency, { files: files(length), engine: "mssql", report: reportSaying("One sentence."), compact }));
  for (const [compact, room] of [[false, 12], [true, 8]] as const) {
    const cut = markup(room + 1, compact);
    expect(cut).toContain(t("ui.beyond_time.storage.shown", { shown: String(room), total: String(room + 1) }));
    expect(cut).toContain(`file-${room - 1}<`);
    expect(cut).not.toContain(`file-${room}<`);
    const whole = markup(room, compact);
    expect(whole).toContain(`file-${room - 1}<`);
    expect(whole).not.toContain("Showing");
  }
});
