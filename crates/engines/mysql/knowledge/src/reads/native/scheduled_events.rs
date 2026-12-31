//! One native catalog reader serves explicit scans and retained Jobs capture. It never runs an event.
use super::{instance, integer, invalid, metadata, one, text};
use crate::reads::session::Value;
use crate::{
    grants::Grants,
    jobs::{
        self, MysqlEventCatalogLayout, MysqlEventSchedulerSetting, MysqlEventsMetadata,
        SOURCE as MYSQL_SCHEDULED_EVENTS_SOURCE,
    },
    reads::{Availability, AvailabilityRule, ServerFeatures, capture::recipes::rights::EVENTS},
};
use crate::{
    reads::session::QueryRead,
    reads::session::Rec,
    reads::{Flavor, session::Target},
};
use culprit_model::{
    Error, ErrorCode, ObservationBounds, Result, SourceFailure, StateSourceCoverage,
    coverage::{HiddenRows, SourcePart, WhyPartial},
    time::canonical_time,
};
use culprit_protocol::{CollectionBudget, CollectionStop, NativeReadContext, SourcePartition};
use std::collections::BTreeSet;

#[derive(Clone, Debug, PartialEq, Eq)]
struct Configuration {
    scheduler: Option<MysqlEventSchedulerSetting>,
    time_zone: Option<String>,
}

pub struct Context {
    connection: metadata::ConnectionContext,
    identity: instance::Identity,
    configuration: Configuration,
    grants: Grants,
    observed_at: String,
}
impl Context {
    /// `before` is the first answer of the same read, see [`metadata::read`].
    pub async fn read<R: QueryRead>(reader: &mut R, target: Target<'_>, before: Option<&Self>) -> Result<Self> {
        let connection = metadata::connection_context(reader, target).await?;
        if connection.connection_id == 0 {
            return Err(CollectionStop::SourceUnavailable.error());
        }
        if !supported(connection.flavor, &connection.version) {
            return Err(unsupported());
        }
        let row = one(reader, &jobs::configuration_query(connection.flavor), vec![]).await?;
        let configuration = Configuration {
            scheduler: scheduler(&row, "event_scheduler")?,
            time_zone: row.native_text("session_time_zone")?,
        };
        let identity = instance::Platform::from_connection(&connection).identify(reader, &row).await?;
        let observed_at = canonical_time(&text(&row, "observed_at")?)?;
        if ObservationBounds::new(&connection.at, &observed_at).is_none() {
            return Err(CollectionStop::SourceChanged.error());
        }
        let grants = match before.filter(|before| before.connection.connection_id == connection.connection_id) {
            Some(before) => before.grants.clone(),
            None => Grants::read(reader, connection.names()).await?,
        };
        Ok(Self { connection, identity, configuration, grants, observed_at })
    }
    fn hidden_events(&self) -> Option<HiddenRows> {
        HiddenRows::of(EVENTS, self.connection.flavor.platforms(), |right| self.grants.held(right))
    }
    fn same_source(&self, after: &Self) -> bool {
        self.connection.same_source(&after.connection)
            && self.identity == after.identity
            && self.configuration == after.configuration
            && ObservationBounds::new(&self.observed_at, &after.connection.at).is_some()
    }
    fn completed(&self, after: &Self) -> Result<NativeReadContext> {
        if !self.same_source(after) {
            return Err(CollectionStop::SourceChanged.error());
        }
        let owner = NativeReadContext {
            target: self.connection.database.clone().into(),
            partition: SourcePartition::InstanceLocal {
                member: Some(self.identity.resource.clone()),
                epoch: Some(super::local_context::process_epoch(self.identity.started_second)),
            },
            observed_from: canonical_time(&self.connection.at)?,
            observed_until: after.observed_at.clone(),
            database_writable: Some(!self.connection.read_only),
        };
        owner.has_qualified_local_owner().then_some(owner).ok_or_else(invalid)
    }
    pub fn verifies(&self, after: &Self, observed_until: &str) -> bool {
        self.same_source(after) && ObservationBounds::new(observed_until, &after.connection.at).is_some()
    }
}
fn supported(flavor: Flavor, version: &str) -> bool {
    AvailabilityRule::Jobs.available(ServerFeatures { flavor, version, performance_schema: false })
        == Availability::Available
}

fn unsupported() -> Error {
    Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported"))
}

pub struct Capture {
    pub snapshot: jobs::EventAcquisition,
    pub context: Context,
}
pub async fn capture<R: QueryRead>(reader: &mut R, target: Target<'_>, budget: &CollectionBudget) -> Result<Capture> {
    let limit = (budget.max_snapshot_rows as usize).min(jobs::MAX_EVENTS as usize);
    if limit == 0 {
        return Err(CollectionStop::RowLimit.error());
    }
    let before = Context::read(reader, target, None).await?;
    let hidden = before.hidden_events();
    let names = before.connection.names();
    let mut metadata = MysqlEventsMetadata {
        scheduler_setting: before.configuration.scheduler,
        scheduler_observed_at: before.observed_at.clone(),
        database_event_visibility: hidden.is_none(),
        session_time_zone: before.configuration.time_zone.clone(),
        database_writable: !before.connection.read_only,
        layout: MysqlEventCatalogLayout::Available,
    };
    let mut events = Vec::new();
    let mut data_clocks = Vec::new();
    let coverage = match layout(reader).await {
        Ok(true) => match reader
            .read(
                &jobs::events_query(before.connection.flavor),
                vec![Value::from(names.of_programs()?), Value::from((limit + 1) as u64)],
                limit + 1,
            )
            .await
        {
            Ok(mut rows) => {
                names.as_in_the_catalog(&mut rows, &["event_schema"])?;
                if rows.is_empty() {
                    return Err(invalid());
                }
                let mut seen = BTreeSet::new();
                let row_count = rows.len();
                for row in rows {
                    data_clocks.push(validate_data_owner(&row, &before)?);
                    if row.native_text("event_schema")?.is_none() {
                        if row_count != 1 {
                            return Err(invalid());
                        }
                        for field in [
                            "event_name",
                            "status",
                            "event_type",
                            "time_zone",
                            "interval_value",
                            "interval_field",
                            "execute_at",
                            "starts",
                            "ends",
                            "last_started",
                            "created",
                            "last_altered",
                        ] {
                            if row.native_text(field)?.is_some() {
                                return Err(invalid());
                            }
                        }
                        continue;
                    }
                    let event = jobs::decode_event(&row, &before.connection.database_name)?;
                    if !seen.insert((event.schema.clone(), event.name.clone())) {
                        return Err(invalid());
                    }
                    events.push(event);
                }
                let part = if events.len() > limit {
                    Some(SourcePart::FirstRows { of: None })
                } else {
                    let understood = events.iter().all(|event| event.understood());
                    (!understood).then_some(SourcePart::Because(WhyPartial::NotUnderstood))
                };
                let count = events.len().min(limit) as u32;
                StateSourceCoverage::collected(MYSQL_SCHEDULED_EVENTS_SOURCE.into(), count)
                    .with_part(part)
                    .without_hidden(hidden)
            }
            Err(error) => unavailable(error)?,
        },
        Ok(false) => {
            metadata.layout = MysqlEventCatalogLayout::Unsupported;
            unavailable(unsupported())?
        }
        Err(error) => {
            metadata.layout = if error.code == ErrorCode::PermissionDenied {
                MysqlEventCatalogLayout::PermissionDenied
            } else {
                MysqlEventCatalogLayout::ReadFailed
            };
            unavailable(error)?
        }
    };
    let after = Context::read(reader, target, Some(&before)).await?;
    let context = before.completed(&after)?;
    let bounds = ObservationBounds::new(&context.observed_from, &context.observed_until).ok_or_else(invalid)?;
    if data_clocks.iter().any(|at| !bounds.contains(at))
        || events.iter().any(|event| !bounds.contains(event.observed_at.as_str()))
    {
        return Err(CollectionStop::SourceChanged.error());
    }
    events.truncate(limit);
    let snapshot = jobs::acquire_events(context, metadata, coverage, events, budget)?;
    Ok(Capture { snapshot, context: after })
}
fn unavailable(error: Error) -> Result<StateSourceCoverage> {
    if error.detail.is_some()
        || !matches!(
            error.code,
            ErrorCode::PermissionDenied | ErrorCode::Unsupported | ErrorCode::NotFound | ErrorCode::QueryFailed
        )
    {
        return Err(error);
    }
    Ok(StateSourceCoverage::unavailable(MYSQL_SCHEDULED_EVENTS_SOURCE.into(), SourceFailure::of(&error, EVENTS), None))
}
async fn layout<R: QueryRead>(reader: &mut R) -> Result<bool> {
    let rows = reader.read(&jobs::layout_query(), vec![], jobs::COLUMNS.len() + 1).await?;
    let columns =
        rows.iter().map(|row| Ok((text(row, "column_name")?, text(row, "data_type")?))).collect::<Result<Vec<_>>>()?;
    Ok(jobs::supported_layout(columns.iter().map(|(name, kind)| (name.as_str(), kind.as_str())))
        && columns.iter().all(|(name, kind)| {
            jobs::COLUMNS.iter().any(|(column, clock)| {
                column.eq_ignore_ascii_case(name)
                    && (*clock || matches!(kind.to_ascii_lowercase().as_str(), "varchar" | "char" | "enum"))
            })
        }))
}
fn scheduler(row: &Rec, field: &str) -> Result<Option<MysqlEventSchedulerSetting>> {
    Ok(row.native_text(field)?.map(|value| MysqlEventSchedulerSetting::from_native(&value)))
}
fn validate_data_owner(row: &Rec, before: &Context) -> Result<String> {
    let resource = instance::resource(before.connection.flavor, &text(row, "source_member")?)?;
    if resource != before.identity.resource
        || integer(row, "source_connection_id")? != before.connection.connection_id
        || crate::instance::reads_only(row, "source_read_only", "source_innodb_read_only")?
            != before.connection.read_only
        || row.native_text("source_time_zone")? != before.configuration.time_zone
        || scheduler(row, "source_scheduler")? != before.configuration.scheduler
    {
        return Err(CollectionStop::SourceChanged.error());
    }
    canonical_time(&text(row, "observed_at")?)
}
#[cfg(any(test, feature = "native-test-support"))]
pub mod test_support;
#[cfg(test)]
mod tests;
