import { key } from "../../i18n";
import { endpoint, profile, register } from "../fields";

export const clickhouseEditor = register("clickhouse", key("ui.archives.clickhouse"), [
  ...endpoint,
  { ...profile, hint: key("ui.archives.form_clickhouse_auth"), wide: true },
  { name: "username", label: key("ui.new_connection_form.user") },
  { name: "password", label: key("ui.new_connection_form.password"), type: "password" },
], (kind, read) => ({
  warehouse: {
    kind, endpoint: read("endpoint"), database: read("database"),
    username: read("username"), credential_name: read("warehouseProfile"),
  },
  password: read("password"),
}));
