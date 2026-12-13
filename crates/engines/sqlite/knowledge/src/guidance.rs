//! Native advice for the file database. The host supplies the admitted name and binds the advice.
use culprit_check_kit::index_remedy::{ExistingIndexAdvice, ExistingIndexChange};
use culprit_model::{key, t};

pub const REPLICATION_EMPTY: &str = key!("view.dashboard.replication.none_sqlite");
pub const WAIT_UNAVAILABLE: &str = key!("view.dashboard.waits.sqlite");

pub fn table_ddl_source(is_virtual: bool) -> culprit_model::catalog::TableDdlSource {
    use culprit_model::catalog::TableDdlSource;
    if is_virtual {
        TableDdlSource::CapturedOnly(culprit_model::message!("ui.schema_model.virtual_missing"))
    } else {
        use culprit_model::catalog::CatalogDdl;
        TableDdlSource::Catalog(CatalogDdl { captured_indexes_only: true, ..CatalogDdl::standard() })
    }
}

pub fn modify_existing_index(change: &ExistingIndexChange<'_>) -> ExistingIndexAdvice {
    if !change.index.is_disabled {
        return change.separate_index(|| {
            t!("common.widen_index.no_include", engine = culprit_sqlite_portable::PROFILE.server_name(change.server()))
        });
    }
    use culprit_sqlite_portable::advice_fragments as sql;
    let index = change.index;
    let mut builder = culprit_model::AdviceSql::builder();
    builder
        .fragment(sql::REINDEX)
        .qualified_object(
            &[&index.schema, &index.name],
            &sql::ADVICE_SYNTAX,
            culprit_model::AdviceIdentifierQuote::Engine,
        )
        .fragment(sql::SEMICOLON);
    change.restore(Some(builder.build().into()), t!("common.bring_back.sqlite", index = &index.name))
}
