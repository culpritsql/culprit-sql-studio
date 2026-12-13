import { product } from "../product";
import { key } from "../../i18n";

export const sqlite = product(
  new URL("../../../../../assets/providers/sqlite.svg", import.meta.url),
  (languages) => languages.SQLite,
  { defaultSchema: "main", fileSecurityNotice: key("ui.connection_security.sqlite") },
);
