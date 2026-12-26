import type { SessionStatementContext } from "../gen/SessionStatementContext";
import { t } from "./i18n";

/** What the SQL beside a session is. An idle session's last SQL is context: its locks can be older. */
export function statementLabel(context: SessionStatementContext): string {
  switch (context) {
    case "current-request":
      return t("view.session_census.sql.current");
    case "prior-session-batch":
      return t("view.session_census.sql.previous");
    case "previous-statement":
      return t("view.session_census.sql.previous_statement");
  }
}
