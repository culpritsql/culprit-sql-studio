import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import type { ConnectionReview } from "../../gen/ConnectionReview";
import type { ImportCandidate } from "../../gen/ImportCandidate";
import type { SkippedImport } from "../../gen/SkippedImport";
import { CandidateRow, SkippedImportNotices } from "./DiscoverPanel";

test("import review row renders not-imported option names and unnamed counts without leaking values", () => {
  const review: ConnectionReview = {
    engine: "postgres",
    host: "orders.example",
    port: 5432,
    database: "shop",
    user: "reader",
    auth: "password",
    tls_mode: { kind: "default", id: "verify-full", label_key: "ui.connection_security.mode.verify_identity", local: false },
    certificate_hostname: null,
    trust_server_certificate: null,
    application_intent: null,
    bundled_rds_ca: false,
    weaker_than_default: false,
    ca_certificate: null,
    ca_extends_default_roots: false,
    source_tls_not_imported: true,
  };
  const row: ImportCandidate = {
    alias: "pg-review",
    source: "datagrip",
    origin: "pg-review",
    file: "dataSources.xml",
    engine: "postgres",
    environment: "development",
    host: "orders.example",
    port: 5432,
    database: "shop",
    user: "reader",
    auth: "password",
    options: {},
    options_not_imported: ["connect_timeout", "trustServerCertificate"],
    unnamed_options_not_imported: 2,
    note: null,
    saved_as: null,
    review,
    candidate_id: "cand-1",
  };
  const html = renderToStaticMarkup(
    <CandidateRow
      row={row}
      alias={row.alias}
      checked={true}
      busy={false}
      identity={{ summary: "orders.example:5432/shop · reader", full: "PostgreSQL · orders.example:5432/shop · reader" }}
      onPick={() => {}}
      onAlias={() => {}}
    />,
  );
  expect(html).toContain("Options not imported");
  expect(html).toContain("connect_timeout");
  expect(html).toContain("trustServerCertificate");
  expect(html).toContain("2 other options");
});

test("skipped import notices render closed reasons and known flows without raw untrusted values", () => {
  const skipped: SkippedImport[] = [
    {
      alias: "mssql-conflict-auth",
      origin: "mssql-conflict-auth",
      source: "datagrip",
      file: "dataSources.xml",
      engine: "mssql",
      reason: { kind: "conflicting-auth-selector" },
      message: "Skipped 'mssql-conflict-auth': conflicting authentication settings were found in the source connection string.",
    },
    {
      alias: "mssql-krb",
      origin: "mssql-krb",
      source: "datagrip",
      file: "dataSources.xml",
      engine: "mssql",
      reason: { kind: "unsupported-auth-selector", flow: "Kerberos" },
      message: "Skipped 'mssql-krb': authentication flow 'Kerberos' is not supported by Culprit.",
    },
    {
      alias: "mssql-hostile",
      origin: "CANARY_RAW_SELECTOR",
      source: "datagrip",
      file: "dataSources.xml",
      engine: "mssql",
      reason: { kind: "unsupported-auth-selector" },
      message: "Skipped 'mssql-hostile': its authentication selector is not supported by Culprit.",
    },
    {
      alias: "mssql-hostile",
      origin: "CANARY_RAW_ORIGIN_DUP",
      source: "datagrip",
      file: "dataSources.xml",
      engine: "mysql",
      reason: { kind: "conflicting-url-engine", url_engine: "mssql" },
      message: "Skipped 'mssql-hostile': the connection URL engine 'mssql' does not match this profile.",
    },
  ];
  const html = renderToStaticMarkup(<SkippedImportNotices items={skipped} />);
  expect(html).toContain("4 connections skipped");
  expect(html).toContain("mssql-conflict-auth");
  expect(html).toContain("mssql-krb");
  expect(html).toContain("Kerberos");
  expect(html).toContain("mssql-hostile");
  expect(html).toContain("the connection URL engine &#x27;mssql&#x27; does not match this profile");
  expect(html).not.toContain("CANARY_RAW_SELECTOR");
  expect(html).not.toContain("CANARY_RAW_ORIGIN_DUP");
});
