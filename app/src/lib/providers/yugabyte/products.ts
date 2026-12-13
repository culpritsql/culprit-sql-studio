import { product } from "../product";

export const yugabyte = product(
  new URL("../../../../../assets/providers/yugabyte.svg", import.meta.url),
  (languages) => languages.PostgreSQL,
  { defaultSchema: "public" },
);
