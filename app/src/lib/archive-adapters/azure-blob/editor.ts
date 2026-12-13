import { key } from "../../i18n";
import { prefix, recoveryProfile, register } from "../fields";

export const blobEditor = register("azure-blob", key("ui.archives.azure_blob"), [
  { name: "account", label: key("ui.archives.account") },
  { name: "container", label: key("ui.archives.container") },
  prefix,
  { ...recoveryProfile, hint: key("ui.archives.form_blob_auth") },
  { name: "recoveryTenant", label: key("ui.archives.tenant"), optional: true },
], (kind, read) => ({
  kind, account: read("account"), container: read("container"), prefix: read("prefix"),
  authentication: { name: read("recoveryProfile"), tenant: read("recoveryTenant") || null },
}));
