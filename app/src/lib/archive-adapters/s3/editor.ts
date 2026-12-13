import { key } from "../../i18n";
import { prefix, recoveryProfile, register } from "../fields";

export const s3Editor = register("s3", key("ui.archives.s3"), [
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
