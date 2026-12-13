import { key } from "../i18n";

export type ArchiveField = {
  name: string;
  label: string;
  type?: "text" | "password" | "url";
  initial?: string;
  wide?: boolean;
  optional?: boolean;
  hint?: string;
};

export function value(data: FormData, name: string) {
  const field = data.get(name);
  return typeof field === "string" ? field : "";
}

/** The builder can only read fields declared by this form. */
export function register<const Kind extends string, const Fields extends readonly ArchiveField[], Output>(
  kind: Kind,
  label: string,
  fields: Fields,
  build: (kind: Kind, read: (field: Fields[number]["name"]) => string) => Output,
) {
  return { kind, label, fields, read: (data: FormData) => build(kind, (name) => value(data, name)) };
}

export const endpoint = [
  { name: "database", label: key("ui.connection_settings.database") },
  { name: "endpoint", label: key("ui.archives.endpoint"), type: "url", wide: true },
] as const;
export const profile = { name: "warehouseProfile", label: key("ui.archives.warehouse_profile"), initial: "warehouse-read" } as const;

export const recoveryProfile = { name: "recoveryProfile", label: key("ui.archives.recovery_profile"), initial: "recovery-read" } as const;
export const prefix = { name: "prefix", label: key("ui.archives.prefix") } as const;
