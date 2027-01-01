import type { PayloadUnavailable } from "../gen/PayloadUnavailable";
import { t } from "./i18n";

const REASONS: Record<PayloadUnavailable, string> = {
  missing: "evidence.cli.page_holders.sql_missing",
  restricted: "evidence.cli.page_holders.sql_restricted",
  encrypted: "evidence.cli.page_holders.sql_encrypted",
  oversized: "evidence.cli.page_holders.sql_oversized",
  "redaction-failed": "evidence.cli.page_holders.sql_redaction_failed",
  "not-collected": "evidence.cli.page_holders.sql_not_collected",
  "source-unavailable": "evidence.cli.page_holders.sql_source_unavailable",
  "kept-in-original": "evidence.cli.page_holders.sql_in_original",
  "not-in-time": "evidence.cli.page_holders.sql_not_in_time",
  "being-changed": "evidence.cli.page_holders.sql_being_changed",
  "several-statements": "evidence.cli.page_holders.sql_several_statements",
  "session-moved-on": "evidence.cli.page_holders.sql_session_moved_on",
  "not-understood": "evidence.cli.page_holders.sql_not_understood",
};

/** Why a statement isn't here. The words are those of the reports. */
export function whySqlIsMissing(reason: PayloadUnavailable): string {
  return t(REASONS[reason]);
}
