//! A bounded catalog observation, never base-table maintenance or an exclusive workload contribution.
use culprit_model::{
    Error, ErrorCode, LocalizedText, Result, SourceId, SourceOutcome, SourceState, i18n::Message, locate_error,
    message, t,
};
use culprit_protocol::{CollectionStop, captured_snapshot::CapturedSnapshotRead};

use super::configuration_report::entry as configuration_entry;
use super::{MssqlIndexParentKind, MssqlIndexSnapshot};
use crate::{catalog::interpretation::CatalogOriginal, facts::snapshot::OwnSource};

pub const REPORT_TITLE: culprit_check_kit::sections::SectionTitle =
    culprit_check_kit::sections::SectionTitle::new(culprit_model::catalog_key!("view.indexed_views.title"));

pub const MAX_ENTRIES: usize = 64;
pub const MAX_COLUMNS: usize = 32;

pub use culprit_mssql_portable::reports::catalog::IndexedViewIndexEntry;

pub type IndexedViewsReport =
    culprit_mssql_portable::reports::catalog::IndexedViewsReport<culprit_protocol::NativeReadContext>;

pub fn unavailable(reason: &Message) -> IndexedViewsReport {
    let source = SourceOutcome {
        source: SourceId::parse(crate::read_sources::catalog::INDEXES.id).expect("a valid source identifier"),
        state: SourceState::Unavailable,
        reason: Some(LocalizedText::new(reason.clone())),
    };
    // An explicit withdrawn carrier has no retained native population or replacement current scope.
    report(source, Some(false), Vec::new(), 0)
}

fn render(
    indexes: &[MssqlIndexSnapshot],
    source: SourceOutcome,
    read_complete: Option<bool>,
) -> Result<IndexedViewsReport> {
    let rows = indexes.iter().map(|index| (index, None)).collect::<Vec<_>>();
    render_entries(&rows, source, read_complete)
}

pub(in crate::catalog) fn render_entries(
    indexes: &[(&MssqlIndexSnapshot, Option<&str>)],
    source: SourceOutcome,
    read_complete: Option<bool>,
) -> Result<IndexedViewsReport> {
    let visible = !matches!(source.state, SourceState::Unavailable | SourceState::NotApplicable);
    let entries = if visible {
        indexes.iter().take(MAX_ENTRIES).map(|(index, key)| entry(index, *key)).collect::<Result<Vec<_>>>()?
    } else {
        Vec::new()
    };
    Ok(report(source, read_complete, entries, if visible { indexes.len() as u32 } else { 0 }))
}

fn report(
    source: SourceOutcome,
    read_complete: Option<bool>,
    entries: Vec<IndexedViewIndexEntry>,
    observed: u32,
) -> IndexedViewsReport {
    let mut limitations = vec![
        t!("view.indexed_views.limit.definition"),
        t!("view.indexed_views.limit.usage"),
        t!("view.indexed_views.limit.visibility"),
        t!("view.indexed_views.verify"),
        t!("view.index_configuration.limit.identity"),
        t!("view.index_configuration.limit.time"),
    ];
    if source.state == SourceState::Partial || read_complete == Some(false) {
        limitations.push(t!("view.indexed_views.partial"));
    }
    if entries.len() < observed as usize {
        limitations.push(t!("view.indexed_views.presentation_limited", shown = entries.len(), total = observed));
    }
    let summary = if matches!(source.state, SourceState::Unavailable | SourceState::NotApplicable) {
        t!("view.indexed_views.unavailable")
    } else {
        t!("view.indexed_views.summary", count = observed)
    };
    IndexedViewsReport {
        context: None,
        source,
        read_complete,
        native_index_rows: None,
        observed_index_rows: 0,
        observed_view_indexes: observed,
        entries_limited: entries.len() < observed as usize,
        title: REPORT_TITLE.display(),
        summary,
        qualification: t!("view.indexed_views.qualification"),
        entries,
        limitations,
    }
}

fn entry(index: &MssqlIndexSnapshot, reference: Option<&str>) -> Result<IndexedViewIndexEntry> {
    if !index.is_valid() || index.parent_kind != MssqlIndexParentKind::IndexedView {
        return Err(locate_error!(invalid()));
    }
    Ok(IndexedViewIndexEntry {
        observation_key: reference.map(str::to_owned),
        parent_object: index.parent_object.clone(),
        parent_schema: index.parent_schema.clone(),
        parent_name: index.parent_name.clone(),
        parent_modified_without_offset: index.parent_modified_without_offset.clone(),
        index_id: index.index_id,
        index_name: index.name.clone(),
        type_code: index.type_code,
        native_type: index.native_type.clone(),
        unique: index.unique,
        disabled: index.disabled,
        reserved_bytes: index.reserved_bytes,
        native_columns: index.columns.len() as u32,
        columns_limited: index.columns.len() > MAX_COLUMNS,
        columns: index.columns.iter().take(MAX_COLUMNS).cloned().collect(),
        usage: index.usage.clone(),
        configuration: index
            .configuration
            .as_deref()
            .map(|config| configuration_entry(config, reference).map(Box::new))
            .transpose()?,
    })
}

pub fn current(
    engine: &culprit_model::EngineId,
    sources: &[SourceOutcome],
    catalog: &super::MssqlIndexedViewCatalog,
) -> Result<IndexedViewsReport> {
    let mut matched =
        sources.iter().filter(|source| source.source == crate::catalog::capture::CatalogRead::Indexes.source());
    if engine != &crate::ID
        || !catalog.is_valid()
        || matched.next() != Some(&catalog.source)
        || matched.next().is_some()
    {
        return Err(locate_error!(invalid()));
    }
    render_snapshot(
        &catalog.indexes,
        catalog.source.clone(),
        catalog.retained_index_rows,
        catalog.parent_prefix_complete,
    )
}

fn render_snapshot(
    indexes: &[MssqlIndexSnapshot],
    source: SourceOutcome,
    retained_index_rows: Option<u32>,
    parent_prefix_complete: bool,
) -> Result<IndexedViewsReport> {
    let mut report = render(indexes, source, None)?;
    report.native_index_rows = retained_index_rows;
    report.observed_index_rows = retained_index_rows.unwrap_or(0);
    if !parent_prefix_complete {
        report.limitations.push(t!("view.indexed_views.partial"));
    }
    report.limitations.push(t!("view.indexed_views.limit.scan"));
    Ok(report)
}

pub fn explain_capture<Source: OwnSource>(
    read: &CapturedSnapshotRead<Source, Source::Row>,
) -> Result<IndexedViewsReport> {
    CatalogOriginal::from_capture(read, CAPTURE)?.indexed_views()
}

pub const CAPTURE: crate::catalog::interpretation::CatalogSource<'static> =
    crate::catalog::interpretation::CatalogSource::Capture { partial: partial_message, error: source_error_message };

fn partial_message() -> Message {
    message!("view.indexed_views.partial")
}

fn source_error_message(code: ErrorCode) -> Message {
    message!(
        "view.indexed_views.source_error",
        reason = culprit_model::i18n::MessageValue::keyword(match code {
            ErrorCode::PermissionDenied => "permission",
            ErrorCode::Unsupported => "unsupported",
            _ => "read",
        })
    )
}

pub fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unavailable_index_history_keeps_the_qualified_reason_for_a_language_change() {
        let reason = source_error_message(ErrorCode::PermissionDenied);
        let retained = unavailable(&reason).source.reason.unwrap();
        assert_eq!(retained.text(), reason.render());
        assert_eq!(retained.source(), Some(&reason));
    }

    #[test]
    fn snapshot_limitations_and_source_error_reasons_follow_owner_rules() {
        let source = SourceOutcome {
            source: SourceId::parse(crate::read_sources::catalog::INDEXES.id).unwrap(),
            state: SourceState::Collected,
            reason: None,
        };
        let complete = render_snapshot(&[], source.clone(), Some(5), true).unwrap();
        assert_eq!(complete.native_index_rows, Some(5));
        assert_eq!(complete.observed_index_rows, 5);
        assert!(complete.limitations.iter().any(|item| item == &t!("view.indexed_views.limit.scan")));
        assert!(!complete.limitations.iter().any(|item| item == &t!("view.indexed_views.partial")));

        let truncated = render_snapshot(&[], source, None, false).unwrap();
        assert_eq!(truncated.native_index_rows, None);
        assert_eq!(truncated.observed_index_rows, 0);
        assert!(truncated.limitations.iter().any(|item| item == &t!("view.indexed_views.partial")));
        assert!(truncated.limitations.iter().any(|item| item == &t!("view.indexed_views.limit.scan")));

        assert_eq!(partial_message(), message!("view.indexed_views.partial"));
        assert_eq!(
            source_error_message(ErrorCode::PermissionDenied),
            message!(
                "view.indexed_views.source_error",
                reason = culprit_model::i18n::MessageValue::keyword("permission")
            )
        );
        assert_eq!(
            source_error_message(ErrorCode::Unsupported),
            message!(
                "view.indexed_views.source_error",
                reason = culprit_model::i18n::MessageValue::keyword("unsupported")
            )
        );
        assert_eq!(
            source_error_message(ErrorCode::QueryFailed),
            message!("view.indexed_views.source_error", reason = culprit_model::i18n::MessageValue::keyword("read"))
        );
    }
}
