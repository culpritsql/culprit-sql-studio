//! Match the selected history family and the exact native time window.
//! Only a scoped history can establish the owner of bounded resource samples.
use crate::{
    CollectionRequestFields, DatasetFields, SampleHistoryHeader,
    collection_selection::CollectionSelection,
    invalid_page,
    source_observation::{CollectionSource, SampleScope, SourceObservation},
};
use culprit_model::{Result, locate_error, parse_utc_instant};

impl<D, Settings, Profile, Request, Blocking, Scope, Fact: SampleScope>
    SourceObservation<DatasetFields<D>, Settings, Profile, Request, Blocking, Scope, Fact>
{
    pub fn matches_history_request<Row, Target, Focus, Execution>(
        source: &impl CollectionSource<Observation = Self>,
        request: &CollectionRequestFields<CollectionSelection<D, Row, Target, Focus, Execution>>,
    ) -> Result<()> {
        let (from, until) =
            request.bounds().map_err(|_| locate_error!(invalid_page(), "telemetry.request.history_request_bounds"))?;
        let (start, end) = match (source.observation(), &request.selection) {
            (Self::QueryHistory(history), CollectionSelection::QueryHistory { .. }) => {
                if !history.is_valid() {
                    return Err(locate_error!(invalid_page(), "telemetry.request.query_history_valid"));
                }
                (history.interval.from.as_str(), history.interval.until.as_str())
            }
            (
                Self::SampleHistory { header: SampleHistoryHeader::Retained(history), scope: None },
                CollectionSelection::ResourceHistory { .. },
            ) => {
                if !history.is_valid() {
                    return Err(locate_error!(invalid_page(), "telemetry.request.retained_resource_history_valid"));
                }
                (history.from.as_str(), history.until.as_str())
            }
            (Self::SampleHistory { header, scope: Some(scope) }, CollectionSelection::ResourceHistory { .. }) => {
                if scope.source_history(source, header).is_none() {
                    return Err(locate_error!(invalid_page(), "telemetry.request.scoped_resource_history_valid"));
                }
                if header.expected_records() > request.budget.max_snapshot_rows {
                    return Err(locate_error!(invalid_page(), "telemetry.request.scoped_resource_history_row_limit"));
                }
                (header.from(), header.until())
            }
            (Self::EventHistory { history, scope: None }, CollectionSelection::DeadlockHistory { .. }) => {
                if !history.is_valid() {
                    return Err(locate_error!(invalid_page(), "telemetry.request.deadlock_history_valid"));
                }
                (history.from.as_str(), history.until.as_str())
            }
            _ => return Err(locate_error!(invalid_page(), "telemetry.request.history_collection_matches")),
        };
        if source.source_name().is_empty() {
            return Err(locate_error!(invalid_page(), "telemetry.request.history_source_named"));
        }
        if !source.target_partition().0.is_valid() {
            return Err(locate_error!(invalid_page(), "telemetry.request.history_target_valid"));
        }
        if !parse_utc_instant(start).is_ok_and(|at| at == from) || !parse_utc_instant(end).is_ok_and(|at| at == until) {
            return Err(locate_error!(invalid_page(), "telemetry.request.history_window_matches"));
        }
        Ok(())
    }
}
