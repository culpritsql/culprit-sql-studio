import type { SaveWarehouseConnection } from "../gen/SaveWarehouseConnection";
import type { WarehouseEndpoint } from "../gen/WarehouseEndpoint";
import type { WarehouseRecovery } from "../gen/WarehouseRecovery";
import { key } from "./i18n";

export type ArchiveKinds = { stores: readonly string[]; recoveries: readonly string[] };
export type ArchiveField = {
  name: string;
  label: string;
  type?: "text" | "password" | "url";
  initial?: string;
  wide?: boolean;
  optional?: boolean;
  hint?: string;
};

function value(data: FormData, name: string) {
  const field = data.get(name);
  return typeof field === "string" ? field : "";
}

/** The builder can only read fields declared by this form. */
function register<const Kind extends string, const Fields extends readonly ArchiveField[], Output>(
  kind: Kind,
  label: string,
  fields: Fields,
  build: (kind: Kind, read: (field: Fields[number]["name"]) => string) => Output,
) {
  return { kind, label, fields, read: (data: FormData) => build(kind, (name) => value(data, name)) };
}

const endpoint = [
  { name: "database", label: key("ui.connection_settings.database") },
  { name: "endpoint", label: key("ui.archives.endpoint"), type: "url", wide: true },
] as const;
const profile = { name: "warehouseProfile", label: key("ui.archives.warehouse_profile"), initial: "warehouse-read" } as const;

const adx = register("adx", key("ui.archives.adx"), [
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

const clickhouse = register("clickhouse", key("ui.archives.clickhouse"), [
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

const recoveryProfile = { name: "recoveryProfile", label: key("ui.archives.recovery_profile"), initial: "recovery-read" } as const;
const prefix = { name: "prefix", label: key("ui.archives.prefix") } as const;

const blob = register("azure-blob", key("ui.archives.azure_blob"), [
  { name: "account", label: key("ui.archives.account") },
  { name: "container", label: key("ui.archives.container") },
  prefix,
  { ...recoveryProfile, hint: key("ui.archives.form_blob_auth") },
  { name: "recoveryTenant", label: key("ui.archives.tenant"), optional: true },
], (kind, read) => ({
  kind, account: read("account"), container: read("container"), prefix: read("prefix"),
  authentication: { name: read("recoveryProfile"), tenant: read("recoveryTenant") || null },
}));

const s3 = register("s3", key("ui.archives.s3"), [
  { name: "region", label: key("ui.archives.region") },
  { name: "bucket", label: key("ui.archives.bucket") },
  prefix,
  { name: "owner", label: key("ui.archives.expected_owner"), wide: true },
  { ...recoveryProfile, hint: key("ui.archives.form_s3_auth") },
  { name: "awsProfile", label: key("ui.archives.aws_profile"), optional: true },
], (kind, read) => ({
  kind, bucket: read("bucket"), region: read("region"), prefix: read("prefix"), expected_owner: read("owner"),
  authentication: { name: read("recoveryProfile"), profile: read("awsProfile") || null },
}));

// Require an editor and the exact generated input shape for every known variant.
const stores = { [adx.kind]: adx, [clickhouse.kind]: clickhouse } satisfies {
  [K in WarehouseEndpoint["kind"]]: { read(data: FormData): { warehouse: Extract<WarehouseEndpoint, { kind: K }>; password: string | null } };
};
const recoveries = { [blob.kind]: blob, [s3.kind]: s3 } satisfies {
  [K in WarehouseRecovery["kind"]]: { read(data: FormData): Extract<WarehouseRecovery, { kind: K }> };
};

export function archiveStoreLabel(kind: string) {
  return Object.values(stores).find((entry) => entry.kind === kind)?.label ?? key("ui.common.unknown");
}

export function previewArchiveKinds(): ArchiveKinds {
  return { stores: Object.keys(stores), recoveries: Object.keys(recoveries) };
}

function supported<T extends { kind: string }>(registered: T[], installed: readonly string[]) {
  const choices = registered.filter((entry) => installed.includes(entry.kind));
  const [first] = choices;
  return first && { first, choices };
}

export function archiveForms(kinds: ArchiveKinds) {
  const store = supported(Object.values(stores), kinds.stores);
  const recovery = supported(Object.values(recoveries), kinds.recoveries);
  return store && recovery ? { store, recovery } : null;
}

export type ArchiveForms = NonNullable<ReturnType<typeof archiveForms>>;

export function archiveConnectionInput(
  data: FormData,
  store: ArchiveForms["store"]["first"],
  recovery: ArchiveForms["recovery"]["first"],
): SaveWarehouseConnection {
  const { warehouse, password } = store.read(data);
  return {
    name: value(data, "name"),
    settings: { warehouse, recovery: recovery.read(data), pipeline: value(data, "pipeline"), shard: value(data, "shard") },
    password,
  };
}
