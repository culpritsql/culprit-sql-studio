import type { Report } from "../gen/Report";
import { SOURCE_IDS } from "../lib/health-sources";
import { t } from "../lib/i18n";
import type { GenericSection } from "../gen/GenericSection";
import type { SectionCell } from "../gen/SectionCell";
import type { SectionValue } from "../gen/SectionValue";
import { healthReportFixture } from "./health-report";

export function sectionValue(key: string, label: string, cell: SectionCell): SectionValue {
  return { key, label: { text: label }, cell };
}

export function suspectPageHistoryReport(unavailable = false): GenericSection {
  const source = SOURCE_IDS.SUSPECT_PAGES;
  return {
    header: {
      id: source,
      provenance: { engine: "mssql", database: null, taken_at: "2020-01-01T00:00:01Z" },
      status: unavailable ? "unavailable" : "collected",
      observed_rows: unavailable ? null : 3,
      sources: [{ source, state: unavailable ? "unavailable" : "collected" }],
      unavailable_reasons: unavailable ? [{ source, message: { text: t("view.suspect_pages.permission") } }] : [],
      title: { text: t("view.suspect_pages.title") },
      limitations: [
        t("view.suspect_pages.limit.scope"), t("view.suspect_pages.limit.incarnation"),
        t("view.suspect_pages.limit.editable"), t("view.suspect_pages.limit.capacity"),
        t("view.suspect_pages.limit.zero"), t("view.suspect_pages.limit.time"),
      ].map(text => ({ text })),
    },
    body: {
      entries: [],
      tables: [],
      prose: [],
      summary: { text: unavailable
        ? t("view.suspect_pages.unavailable")
        : t("view.suspect_pages.recorded", { retained: "3", active: "0" }) },
      values: [
        sectionValue("observed_from", "", { kind: "time", at: "2020-01-01T00:00:00Z" }),
        sectionValue("observed_until", "", { kind: "time", at: "2020-01-01T00:00:01Z" }),
        ...unavailable ? [] : [
          sectionValue("database", t("view.suspect_pages.database"), { kind: "private", identity: "database-name", value: "shop" }),
          sectionValue("native_database_id", t("view.database_properties.native_database_id"), { kind: "private", identity: "native-identity", value: "7" }),
          sectionValue("observed_at", t("view.database_properties.native_clock"), { kind: "time", at: "2020-01-01T00:00:00.5Z" }),
          sectionValue("retained_rows", t("view.suspect_pages.retained"), { kind: "counter", value: "3" }),
          sectionValue("active_rows", t("view.suspect_pages.active"), { kind: "counter", value: "0" }),
        ],
      ],
    },
  };
}

export function suspectPageHealthReport(unavailable = false): Report {
  return healthReportFixture({
    snapshot: { id: "suspect-history", server: { engine: "mssql" }, resources: [], pressure: null, sources: [] },
    sections: [{ kind: "generic", ...suspectPageHistoryReport(unavailable) }],
  });
}
