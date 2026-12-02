import { expect, test } from "bun:test";
import type { Catalog } from "../gen/Catalog";
import type { Engine } from "../gen/Engine";
import { completionConfig } from "./completion";

const cases = [
  ["SQL Server", "mssql", "dbo"],
  ["PostgreSQL", "postgres", "public"],
  ["TimescaleDB", "postgres", "public"],
  ["YugabyteDB", "yugabyte", "public"],
  ["MySQL", "mysql", undefined],
  ["MariaDB", "mysql", undefined],
  ["SQLite", "sqlite", "main"],
  ["ClickHouse", "clickhouse", undefined],
] as const;

const catalog = (...schemas: string[]): Catalog => ({
  databases: ["archive"],
  truncated: false,
  tables: schemas.map((schema) => ({
    schema,
    name: "orders",
    view: false,
    columns: [{ name: "order_id", data_type: "integer" }],
  })),
});

test("completion selects the preferred or only observed schema for each product", () => {
  for (const [name, engine, preferred] of cases) {
    const multiple = completionConfig(engine, catalog("main", "public", "dbo", "sales"));
    expect(multiple.defaultSchema, name).toBe(preferred);
    expect(completionConfig(engine, catalog("sales")).defaultSchema, name).toBe("sales");
    expect(completionConfig(engine, catalog("sales", "warehouse")).defaultSchema, name).toBe(preferred);
  }
  expect(completionConfig("postgres", catalog())).toEqual({});
});

test("catalog completion for an unregistered id currently needs a profile", () => {
  // Landing 1: keep the catalog completions, with no engine-specific preferred schema.
  expect(() => completionConfig("unregistered" as Engine, catalog("sales", "warehouse"))).toThrow(TypeError);
});
