import { product } from "../product";

export const mssql = product(
  new URL("../../../../../assets/providers/mssql.svg", import.meta.url),
  (languages) => languages.MSSQL,
  { defaultSchema: "dbo" },
);
