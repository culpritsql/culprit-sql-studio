import { expect, test } from "bun:test";
import { pathToFileURL } from "node:url";
import { renderToStaticMarkup } from "react-dom/server";
import mssqlLogo from "../../../assets/providers/mssql.svg";
import postgresLogo from "../../../assets/providers/postgres.svg";
import timescaleLogo from "../../../assets/providers/timescale.svg";
import yugabyteLogo from "../../../assets/providers/yugabyte.svg";
import mysqlLogo from "../../../assets/providers/mysql.svg";
import mariadbLogo from "../../../assets/providers/mariadb.svg";
import sqliteLogo from "../../../assets/providers/sqlite.svg";
import clickhouseLogo from "../../../assets/providers/clickhouse.svg";
import { seventh, withSeventhProfile } from "../test/seventh-engine";
import { EngineBadge as Badge, EngineBadgeLogo } from "../components/EngineBadge";
import { engineBadgeLogo } from "../lib/product-ui";
import type { ComponentProps } from "react";

function EngineBadge(props: ComponentProps<typeof Badge>) {
  return <EngineBadgeLogo value={engineBadgeLogo}><Badge {...props} /></EngineBadgeLogo>;
}

const badges = [
  ["mssql", null, "mssql", "SQL Server", mssqlLogo],
  ["postgres", null, "postgres", "PostgreSQL", postgresLogo],
  ["postgres", "TimescaleDB 2.31", "timescale", "TimescaleDB", timescaleLogo],
  ["yugabyte", null, "yugabyte", "YugabyteDB", yugabyteLogo],
  ["mysql", null, "mysql", "MySQL", mysqlLogo],
  ["mysql", "MariaDB 11.8", "mariadb", "MariaDB", mariadbLogo],
  ["sqlite", null, "sqlite", "SQLite", sqliteLogo],
  ["clickhouse", null, "clickhouse", "ClickHouse", clickhouseLogo],
] as const;

for (const [engine, product, brand, label, asset] of badges) {
  // Bun imports a disk path. The rendered src is a URL path, including the drive on Windows.
  const logo = decodeURIComponent(pathToFileURL(asset).pathname);
  test(`${label} keeps its badge asset, accessible name and environment dot`, () => {
    const plain = renderToStaticMarkup(<EngineBadge engine={engine} product={product} />);
    expect(plain).toContain(`class="engine-badge engine-${brand} size-sm" title="${label}" role="img" aria-label="${label}"`);
    expect(plain).toContain(`<img src="${logo}" width="22" height="22" alt="" aria-hidden="true"`);
    expect(plain).not.toContain("engine-env");

    for (const environment of ["production", "staging", "development", "local"] as const) {
      const badged = renderToStaticMarkup(<EngineBadge engine={engine} product={product} environment={environment} size="md" />);
      expect(badged).toContain(`title="${label} · ${environment}" role="img" aria-label="${label} · ${environment}"`);
      expect(badged).toContain(`<img src="${logo}" width="28" height="28" alt="" aria-hidden="true"`);
      expect(badged).toContain(`class="engine-env env-${environment}"`);
    }
  });
}

test("a badge for an unregistered id uses a neutral icon and the generated accessible name", () => {
  withSeventhProfile(() => {
    const html = renderToStaticMarkup(<EngineBadge engine={seventh} environment="production" />);
    expect(html).toContain('class="engine-badge engine-neutral size-sm"');
    expect(html).toContain('role="img" aria-label="Seventh · production"');
    expect(html).toContain('class="engine-env env-production"');
    expect(html).toContain("<svg");
    expect(html).not.toContain("<img");
  });
});
