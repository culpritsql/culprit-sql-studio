//! Environment drift: what differs between two databases that should look alike (alpha vs prod, a replica vs its primary).

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{EngineId, Environment, SourceId, i18n::ReportText};

#[derive(Serialize, Deserialize, TS, Clone, Debug, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct Drift {
    pub a: DriftSide,
    pub b: DriftSide,
    /// "3 differences: 2 indexes and 1 setting" or "No differences in tables, columns, indexes or settings", and what
    /// wasn't compared in full.
    pub summary: ReportText,
    pub items: Vec<DriftItem>,
}

/// One of the compared databases, as of its scan.
#[derive(Serialize, Deserialize, TS, Clone, Debug, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct DriftSide {
    pub connection: String,
    pub environment: Environment,
    pub engine: EngineId,
    pub product: String,
    pub version: String,
    pub database: String,
    pub taken_at: String,
    /// The lists that this scan read less of than the other one, or that neither read. A difference in them can be
    /// missing, so no items doesn't mean that the databases are the same.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[ts(as = "Option<Vec<SourceId>>", optional)]
    pub unread: Vec<SourceId>,
}

impl DriftSide {
    /// "SQL Server 2022 16.0.4295.3", "PostgreSQL 18.6 (Debian …)": product and version without saying the version twice.
    pub fn server(&self) -> String {
        server_label(&self.product, &self.version)
    }
}

/// Combine product and version, omitting a version already included in the product name.
pub fn server_label(product: &str, version: &str) -> String {
    let (first, rest) = version.split_once(' ').unwrap_or((version, ""));
    // "MariaDB 10.11.19" with VERSION() "10.11.19-MariaDB-ubu2204": the product already says the version.
    let product_version = product.rsplit(' ').next().unwrap_or_default();
    let said = product.ends_with(first)
        || (product_version.chars().any(|c| c.is_ascii_digit()) && first.starts_with(product_version));
    match (said, rest.is_empty()) {
        (true, true) => product.to_string(),
        (true, false) => format!("{product} {rest}"),
        (false, _) => format!("{product} {version}"),
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum DriftKind {
    Index,
    Table,
    Column,
    Setting,
    Version,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum DriftPresence {
    OnlyA,
    OnlyB,
    Different,
    /// The same definition under a different name: harmless for performance, worth knowing for migrations.
    Renamed,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct DriftItem {
    pub kind: DriftKind,
    pub presence: DriftPresence,
    /// Table, `table.column`, index or setting name.
    pub subject: String,
    /// One plain sentence: "orders has an index on (customer_id) in alpha that prod lacks".
    pub title: ReportText,
    /// What each side has (a definition, a type, a value).
    pub a: Option<String>,
    pub b: Option<String>,
    /// SQL that makes the side missing something match the other, and which connection it is for.
    #[ts(as = "Option<String>")]
    pub sql: Option<crate::SuggestedSql>,
    pub sql_for: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::{DriftItem, DriftKind, DriftPresence, server_label};

    #[test]
    fn drift_items_round_trip_the_machine_contract_without_inventing_advice() {
        let wire = serde_json::json!({
            "kind": "column",
            "presence": "only-a",
            "subject": "orders.received_at",
            "title": "Missing column",
            "a": "timestamp",
            "b": null,
            "sql": null,
            "sql_for": null
        });
        let item: DriftItem = serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(item.kind, DriftKind::Column);
        assert_eq!(item.presence, DriftPresence::OnlyA);
        assert!(item.sql.is_none() && item.sql_for.is_none());
        assert_eq!(serde_json::to_value(item).unwrap(), wire);
    }

    #[test]
    fn server_labels_never_repeat_the_version() {
        assert_eq!(server_label("SQL Server 2022", "16.0.4295.3"), "SQL Server 2022 16.0.4295.3");
        assert_eq!(server_label("PostgreSQL 18.6", "18.6 (Debian 18.6-1)"), "PostgreSQL 18.6 (Debian 18.6-1)");
        assert_eq!(server_label("MySQL 8.4.3", "8.4.3"), "MySQL 8.4.3");
        assert_eq!(server_label("MariaDB 10.11.19", "10.11.19-MariaDB-ubu2204"), "MariaDB 10.11.19");
    }
}
