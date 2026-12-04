import { expect, test } from "bun:test";
import type { Catalog } from "../gen/Catalog";
import type { Engine } from "../gen/Engine";
import { completionConfig as complete } from "./completion";
import { engineViews } from "../views/engine-registry";

function completionConfig(engine: Engine, catalog: Catalog) {
  return complete(catalog, null, engineViews(engine)?.defaultSchema);
}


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

test("catalog completion retains observed schemas without guessing a preferred one", () => {
  const unknown = "eighth" as Engine;
  const config = completionConfig(unknown, catalog("sales", "warehouse"));
  expect(config.defaultSchema).toBeUndefined();
  expect(config.schema).toHaveProperty("sales");
  expect(config.schema).toHaveProperty("warehouse");
  expect(completionConfig(unknown, catalog("sales")).defaultSchema).toBe("sales");
});
