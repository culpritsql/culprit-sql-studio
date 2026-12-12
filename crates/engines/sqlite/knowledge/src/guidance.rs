//! Native advice for the file database. The host supplies the admitted name and binds the advice.
use culprit_model::{ServerInfo, key, t};

pub const REPLICATION_EMPTY: &str = key!("view.dashboard.replication.none_sqlite");
pub const WAIT_UNAVAILABLE: &str = key!("view.dashboard.waits.sqlite");
pub const SKIP_UNDEFINED_SECONDARY_INDEX_DDL: bool = true;

pub enum ExistingIndexChange {
    Separate { reason: String },
    Restore { sql: culprit_model::AdviceSql, summary: String },
}

pub fn existing_index_change(server: &ServerInfo, disabled: bool, name: &str, schema: &str) -> ExistingIndexChange {
    if disabled {
        use culprit_sqlite_portable::advice_fragments as sql;
        let mut builder = culprit_model::AdviceSql::builder();
        builder
            .fragment(sql::REINDEX)
            .qualified_object(&[schema, name], &sql::ADVICE_SYNTAX, culprit_model::AdviceIdentifierQuote::Engine)
            .fragment(sql::SEMICOLON);
        ExistingIndexChange::Restore { sql: builder.build(), summary: t!("common.bring_back.sqlite", index = name) }
    } else {
        ExistingIndexChange::Separate {
            reason: t!("common.widen_index.no_include", engine = culprit_sqlite_portable::PROFILE.server_name(server)),
        }
    }
}
