//! What Culprit asks about every fact before it's read, stored, published or shared.
use crate::{
    catalog::{database_properties::DATABASE_PROPERTIES_SOURCE, indexes::MssqlIndexedViewCatalog},
    facts::{
        MssqlFact,
        snapshot::{OwnRow, OwnSource, RequestIn},
    },
    operations::storage::FILE_CAPACITY,
    own_reports::labels::carried,
    plan_cache::runtime::read::StatementSource,
    read_sources::activity::STATEMENT_GRANTS,
    reads::RowsOfReads,
    redact::{redact_instance_resources, snapshot::cached_runtime_disposition},
    resources::{
        instance::INSTANCE_RESOURCES_SOURCE, log_rates::CONFIGURED_LOG_RATES_SOURCE,
        managed_instance::MssqlManagedInstanceResourceSample, pool::settings::report as pool_settings, space::report,
    },
    sources::CURRENT_REQUEST_MEMORY,
};
use culprit_model::{
    DatabaseIdentity, GrammarProfile, MeasurementScope, NativeIdentity, Result,
    catalog::CatalogExpression,
    i18n::Message,
    message,
    redact::{HiddenValues, public},
};
use culprit_protocol::{
    DefinitionFields, ObservedSourceId,
    activity::{ActivityRequestFocus, RequestPoint},
    capture_history::RecordedRead,
    captured_snapshot::{CapturedPopulation, CapturedSnapshotRead, OperationalSource},
    own_rows::{HostRow, LendsMut},
    redact::{FactShareDisposition, ShareRows, redact_read_context},
    required_answers::{ReplacedPart, RequiredAnswers},
    settings::SettingObservation,
};
use serde::Serialize;

/// The host's capture keeps three kinds of rows for SQL Server, and proves each kind.
pub trait SharedSource:
    OwnSource
    + StatementSource<Runtime = Self::Row>
    + CapturedPopulation<
        SettingObservation,
        Record: From<Self::Row> + From<SettingObservation> + From<MssqlManagedInstanceResourceSample>,
    > + CapturedPopulation<MssqlManagedInstanceResourceSample>
    + PartialEq
{
}

impl<Source> SharedSource for Source where
    Source: OwnSource
        + StatementSource<Runtime = <Source as culprit_protocol::own_rows::HostSource>::Row>
        + CapturedPopulation<
            SettingObservation,
            Record: From<<Source as culprit_protocol::own_rows::HostSource>::Row>
                        + From<SettingObservation>
                        + From<MssqlManagedInstanceResourceSample>,
        > + CapturedPopulation<MssqlManagedInstanceResourceSample>
        + PartialEq
{
}

impl<Host, Source, Row> RequiredAnswers<Host> for MssqlFact<RequestIn<Row>, Source, Row>
where
    Host: ShareRows<Row = Row>,
    Row: OwnRow<Source = Source> + PartialEq,
    Source: SharedSource<Row = Row> + OperationalSource<Row>,
    ActivityRequestFocus<RequestIn<Row>>: Serialize,
{
    fn snapshot_slot(&self) -> Option<(Option<&'static str>, (&str, MeasurementScope))> {
        let section = match self {
            Self::Section { section, .. } => Some(carried(*section).decl.id),
            Self::PoolSettings(_) => Some(pool_settings::SECTION.id),
            _ => None,
        };
        Some((section, self.singleton_envelope()?))
    }

    fn redact_sample(&mut self, grammar: &GrammarProfile) {
        self.redact_sample(grammar);
    }

    fn record_definitions<'a>(&'a self, fields: &mut DefinitionFields<'a, '_>) {
        self.record_definitions(fields);
    }

    fn replaced_parts(&self) -> Result<Vec<ReplacedPart>> {
        self.replaced_parts()
    }

    fn withdraw_for_sharing(&mut self, hidden: &mut HiddenValues) -> FactShareDisposition {
        match self.read_row_mut() {
            Some(row) => row.share(hidden),
            None => self.snapshot_disposition(),
        }
    }

    fn redact_maintenance_statement(&mut self, _: &dyn Fn(&mut NativeIdentity)) {}

    fn redact_for_sharing(
        &mut self,
        grammar: &GrammarProfile,
        database: &DatabaseIdentity,
        source: &mut ObservedSourceId,
        host: &mut Host,
    ) -> FactShareDisposition {
        let request = |request: &mut RequestPoint<<Row as HostRow>::Session, <Row as HostRow>::Lock>| {
            request.redact_for_grammar(grammar);
            request.hide_context_for_sharing();
        };
        let compiler_row = |row: &mut Row| {
            let own: Option<&mut Self> = row.lend_mut();
            if let Some(fact) = own {
                fact.redact_compilation_sample(grammar, request);
            }
        };
        match self {
            Self::CachedRuntime(read) => cached_runtime_disposition(source, read.redact_uncaptured(host)),
            Self::IndexedViewOriginal(read) => {
                hide_filter_versions(read, message!("view.indexed_views.invalid"), grammar)
            }
            Self::IndexConfiguration(read) => {
                hide_filter_versions(read, message!("view.index_configuration.invalid"), grammar)
            }
            Self::ManagedInstanceResources(read) => recorded(read, message!("view.mi_resources.invalid"), grammar),
            // The pool's limits, and the names of the pool and its databases.
            Self::PoolSettings(read) => recorded(read, message!("view.pool_settings.invalid"), grammar),
            Self::TableMemory(read) => recorded(read, message!("view.table_memory.invalid"), grammar),
            Self::FullTextPopulation(read) => recorded(read, message!("view.full_text_populations.invalid"), grammar),
            Self::NumaNodes(read) => recorded(read, message!("view.numa_nodes.invalid"), grammar),
            Self::ProcessCpuOriginal(read) => recorded(read, message!("view.process_cpu.invalid"), grammar),
            Self::DatabasePerformanceCounters(read) => {
                recorded(read, message!("view.performance_counters.invalid"), grammar)
            }
            Self::IndexedViews(catalog) => {
                let MssqlIndexedViewCatalog { source, retained_index_rows, parent_prefix_complete, indexes } =
                    catalog.as_mut();
                // SQL Server allows no filter on the index of a view, so its rows hold only names and counts.
                public((retained_index_rows, parent_prefix_complete, indexes));
                host.outcome(source);
                FactShareDisposition::Keep
            }
            Self::ChangeCapture(histories) => {
                histories.prepare_for_sharing(grammar);
                FactShareDisposition::Keep
            }
            Self::Section { section, read } => {
                let decl = carried(*section).decl;
                valid_read(read.is_valid(), (2, decl.source), decl.invalid())
            }
            Self::Storage(read) => {
                valid_read(report::explain(read).is_ok(), (1, FILE_CAPACITY.name), message!("view.storage.invalid"))
            }
            Self::DatabasePropertiesRead(read) => valid_read(
                read.is_valid(),
                (5, DATABASE_PROPERTIES_SOURCE),
                message!("view.database_properties.invalid"),
            ),
            Self::RequestMemory(read) => valid_read(
                read.share_for_database(&database.database, request).is_ok(),
                (8, CURRENT_REQUEST_MEMORY.name),
                message!("view.request_memory.invalid_capture"),
            ),
            Self::StatementGrants(read) => valid_read(
                read.redact_for_sharing(grammar).is_ok(),
                (11, STATEMENT_GRANTS.id),
                message!("collection.invalid_source"),
            ),
            Self::InstanceResourcesRead(read) => valid_read(
                redact_instance_resources(read).is_ok(),
                (9, INSTANCE_RESOURCES_SOURCE),
                message!("view.instance_resources.invalid"),
            ),
            Self::ConfiguredLogRatesRead(read) => valid_read(
                read.redact_for_sharing(redact_read_context).is_ok(),
                (10, CONFIGURED_LOG_RATES_SOURCE),
                message!("view.configured_log_rates.invalid"),
            ),
            _ => self.redact_native_for_sharing(database, host, request, compiler_row),
        }
    }
}

fn recorded<Source, Row: Clone>(
    read: &mut RecordedRead<CapturedSnapshotRead<Source, Row>>,
    invalid: Message,
    grammar: &GrammarProfile,
) -> FactShareDisposition
where
    Source: CapturedPopulation<Row, Record: From<Row>>,
{
    read.keep_valid_for_sharing(CapturedSnapshotRead::is_valid, invalid, grammar);
    FactShareDisposition::Keep
}

/// A read without a place for a reason leaves the report if it doesn't prove itself. Its source says why.
fn valid_read(valid: bool, (order, source): (u8, &'static str), message: Message) -> FactShareDisposition {
    if valid {
        FactShareDisposition::Keep
    } else {
        FactShareDisposition::DropAndRecordUnavailable { order, source, message }
    }
}

/// Both reads hold the indexes of tables too. The filter of such an index has a digest of its SQL with the literals.
fn hide_filter_versions<Source: SharedSource>(
    read: &mut RecordedRead<CapturedSnapshotRead<Source, Source::Row>>,
    invalid: Message,
    grammar: &GrammarProfile,
) -> FactShareDisposition {
    recorded(read, invalid.clone(), grammar);
    if let RecordedRead::Captured { read: rows } = read {
        let hidden = rows.hide_for_sharing(|row| match row.lend_mut() {
            Some(MssqlFact::MssqlIndex(index)) => {
                index.filter.as_mut().is_some_and(CatalogExpression::hide_native_version)
            }
            _ => false,
        });
        if hidden.is_err() {
            *read = RecordedRead::Unavailable { reason: invalid };
        }
    }
    FactShareDisposition::Keep
}
