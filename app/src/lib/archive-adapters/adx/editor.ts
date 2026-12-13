import { key } from "../../i18n";
import { endpoint, profile, register } from "../fields";

export const adxEditor = register("adx", key("ui.archives.adx"), [
  ...endpoint,
  { ...profile, hint: key("ui.archives.form_adx_auth") },
  { name: "warehouseTenant", label: key("ui.archives.tenant"), optional: true },
], (kind, read) => ({
  warehouse: {
    kind, endpoint: read("endpoint"), database: read("database"),
    authentication: { name: read("warehouseProfile"), tenant: read("warehouseTenant") || null },
  },
  password: null,
}));
