import { expect, test } from "bun:test";
import { archiveConnectionInput, archiveForms, archiveStoreLabel, previewArchiveKinds } from "./archive-connection";
import { t } from "./i18n";

test("setup needs both supported readers and never substitutes another adapter", () => {
  const installed = previewArchiveKinds();
  expect(archiveForms({ ...installed, stores: ["other"] })).toBeNull();
  expect(archiveForms({ ...installed, recoveries: [] })).toBeNull();
  const subset = archiveForms({ stores: ["other", "clickhouse"], recoveries: ["s3", "other"] })!;
  expect(subset.store.choices.map(({ kind }) => kind)).toEqual(["clickhouse"]);
  expect(subset.recovery.choices.map(({ kind }) => kind)).toEqual(["s3"]);
  expect(t(archiveStoreLabel("unknown-warehouse"))).toBe(t("ui.common.unknown"));
  expect(t(archiveStoreLabel("adx"))).toBe(t("ui.archives.adx"));
  expect(t(archiveStoreLabel("clickhouse"))).toBe(t("ui.archives.clickhouse"));
});

// Even if a browser supplies fields from both providers, only the selected
// adapters' named fields belong in the submitted connection.
function allInputs() {
  const data = new FormData();
  for (const [field, value] of Object.entries({
    name: "history", pipeline: "prod", shard: "east",
    endpoint: "https://warehouse.invalid", database: "archive", warehouseProfile: "analytics",
    username: "reader", password: "example-password",
    account: "account-a", container: "blob-container", recoveryProfile: "recovery",
    bucket: "s3-bucket", owner: "000012345678", region: "region", prefix: "records", awsProfile: "ops",
  })) data.set(field, value);
  return data;
}

test("ADX and Blob use separate named Azure profiles and exclude unrelated credentials", () => {
  const forms = archiveForms(previewArchiveKinds())!;
  const data = allInputs();
  data.set("warehouseTenant", "tenant-a");
  expect(archiveConnectionInput(data, forms.store.first, forms.recovery.first)).toEqual({
    name: "history", password: null,
    settings: {
      pipeline: "prod", shard: "east",
      warehouse: {
        kind: "adx", endpoint: "https://warehouse.invalid", database: "archive",
        authentication: { name: "analytics", tenant: "tenant-a" },
      },
      recovery: {
        kind: "azure-blob", account: "account-a", container: "blob-container", prefix: "records",
        authentication: { name: "recovery", tenant: null },
      },
    },
  });
});

test("ClickHouse passes the password outside settings and S3 preserves the exact expected owner", () => {
  const forms = archiveForms({ stores: ["clickhouse"], recoveries: ["s3"] })!;
  const data = allInputs();
  data.set("recoveryTenant", "other-tenant");
  expect(archiveConnectionInput(data, forms.store.first, forms.recovery.first)).toEqual({
    name: "history", password: "example-password",
    settings: {
      pipeline: "prod", shard: "east",
      warehouse: {
        kind: "clickhouse", endpoint: "https://warehouse.invalid", database: "archive",
        username: "reader", credential_name: "analytics",
      },
      recovery: {
        kind: "s3", bucket: "s3-bucket", region: "region", expected_owner: "000012345678", prefix: "records",
        authentication: { name: "recovery", profile: "ops" },
      },
    },
  });
});
