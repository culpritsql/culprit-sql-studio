import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import type { Error as NativeError } from "../gen/Error";
import type { Report } from "../gen/Report";
import type { ServerInfo } from "../gen/ServerInfo";
import { HealthTab } from "../views/ReportHealth";
import { healthReportFixture, sharedSection } from "../test/health-report";
import { currentAcquisition } from "../test/provider-acquisition";
import { partial } from "../test/fixtures";
import { requireProbe, requireScan } from "./provider-acquisition";
import { t } from "./i18n";

test("probe projection keeps original success separate from unconfirmed settlement without editing the error", () => {
  const acquisition = currentAcquisition();
  const server = partial<ServerInfo>({ database: "original-database" });
  let observed: unknown;
  expect(
    requireProbe({ attempt: { outcome: { kind: "connected", server }, acquisition } }, (value) => {
      observed = value;
    }),
  ).toBe(server);
  expect(observed).toBe(acquisition);
  const error: NativeError = {
    code: "query_failed",
    message: "same-original-error",
    hint: null,
    detail: { "collection-stopped": "cancellation-unconfirmed" },
  };
  const before = JSON.stringify(error);
  expect(() =>
    requireProbe(
      { attempt: { outcome: { kind: "native-work-unconfirmed", original: { kind: "connected", server }, error }, acquisition } },
      (value) => {
        observed = value;
      },
    ),
  ).toThrow();
  try {
    requireProbe({ attempt: {
      outcome: { kind: "native-work-unconfirmed", original: { kind: "connected", server }, error },
      acquisition,
    } });
  } catch (actual) {
    expect(actual).toBe(error);
  }
  expect(JSON.stringify(error)).toBe(before);
  expect(observed).toBe(acquisition);
});
test("failed scan metadata belongs to its request and cannot become a successful report", () => {
  const acquisition = currentAcquisition();
  const error: NativeError = { code: "permission_denied", message: "original", hint: null };
  let observed: unknown;
  try {
    requireScan({ attempt: { kind: "failed", error, acquisition } }, (value) => {
      observed = value;
    });
    throw new Error("expected failed scan");
  } catch (actual) {
    expect(actual).toBe(error);
  }
  expect(observed).toBe(acquisition);
  observed = undefined;
  const report = partial<Report>({ sections: [sharedSection({ kind: "provider_acquisition", body: acquisition })] });
  expect(
    requireScan({ attempt: { kind: "complete", report } }, (value) => {
      observed = value;
    }),
  ).toBe(report);
  expect(observed).toBe(acquisition);

  const absent = partial<Report>({ sections: [] });
  expect(requireScan({ attempt: { kind: "complete", report: absent } }, () => {
    throw new Error("Missing sections cannot supply acquisition evidence");
  })).toBe(absent);
});

test("Health omits client acquisition accounting from database health views", () => {
  const acquisition = currentAcquisition(0);
  if (acquisition.kind !== "available") throw new Error("available");
  acquisition.evidence.native_disposition = "unconfirmed";
  acquisition.evidence.original_failure = { code: "connection_failed", stop: null };
  acquisition.settlement = t("view.provider_acquisition.native.unconfirmed");
  const report = healthReportFixture({
    sections: [sharedSection({ kind: "provider_acquisition", body: acquisition })],
    snapshot: { server: { engine: "postgres" }, sources: [], resources: [], pressure: null },
  });
  const html = renderToStaticMarkup(
    <HealthTab report={report} pressure={null} resources={[]} engineLabel="PostgreSQL" />,
  );
  expect(html).not.toContain(t("view.provider_acquisition.title"));
  expect(html).not.toContain("current-client-acquisition");
  expect(html).toContain(t("ui.health.empty"));
});
