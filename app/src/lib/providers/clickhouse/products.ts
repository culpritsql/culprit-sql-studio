import { product } from "../product";

export const clickhouse = product(
  new URL("../../../../../assets/providers/clickhouse.svg", import.meta.url),
  (languages) => languages.StandardSQL,
);
