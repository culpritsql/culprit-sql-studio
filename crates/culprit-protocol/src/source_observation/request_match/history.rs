//! Match the selected history family and its time window: the exact one, or for events the same on the server's clock.
//! Only a scoped history can establish the owner of bounded resource samples.
use super::SelectedRequest;
use crate::{
    DatasetFields, SampleHistoryHeader,
    collection_selection::CollectionSelection,
    invalid_page,
    source_observation::{CollectionSource, SampleScope, SourceObservation},
};
use culprit_model::{Result, locate_error, parse_utc_instant};

impl<D, Settings, Request, Blocking, Scope, Fact: SampleScope>
    SourceObservation<DatasetFields<D>, Settings, Request, Blocking, Scope, Fact>
{
    pub fn matches_history_request<Row, Target, Focus, Execution>(
        source: &impl CollectionSource<Observation = Self>,
        request: &SelectedRequest<D, Row, Target, Focus, Execution>,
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
                // Its end is on the server's clock and says itself how far the read got. The beginning is what was asked for, or
                // something earlier.
                let begins_later = parse_utc_instant(&history.from).is_ok_and(|begin| begin > from);
                if begins_later {
                    return Err(locate_error!(invalid_page(), "telemetry.request.event_window_begins_in_time"));
                }
                return Self::names_its_source(source);
            }
            _ => return Err(locate_error!(invalid_page(), "telemetry.request.history_collection_matches")),
        };
        Self::names_its_source(source)?;
        if !parse_utc_instant(start).is_ok_and(|at| at == from) || !parse_utc_instant(end).is_ok_and(|at| at == until) {
            return Err(locate_error!(invalid_page(), "telemetry.request.history_window_matches"));
        }
        Ok(())
    }

    fn names_its_source(source: &impl CollectionSource<Observation = Self>) -> Result<()> {
        if source.source_name().is_empty() {
            return Err(locate_error!(invalid_page(), "telemetry.request.history_source_named"));
        }
        if !source.target_partition().0.is_valid() {
            return Err(locate_error!(invalid_page(), "telemetry.request.history_target_valid"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        CollectionBudget, CollectionSubject, EventHistoryDescription, SampleHistoryDescription, SourcePartition,
        source_observation::partition::tests::{NoHeader, Saved, target},
    };

    type Observation = SourceObservation<DatasetFields<()>, (), (), (), (), NoHeader>;
    type Selection = CollectionSelection<(), (), (), (), ()>;

    fn at(time: &str) -> String {
        format!("2026-10-01T{time}:00Z")
    }
    fn matches(observation: Observation, selection: Selection) -> bool {
        let source = Saved { target: target(), partition: SourcePartition::Target, observation };
        let request =
            SelectedRequest { subject: CollectionSubject::Database, selection, budget: CollectionBudget::default() };
        Observation::matches_history_request(&source, &request).is_ok()
    }

    /// Otherwise the numbers of one window would be saved under another one.
    #[test]
    fn retained_samples_have_exactly_the_window_that_was_asked_for() {
        let read = |from: &str, until: &str| {
            let history = SampleHistoryDescription {
                from: at(from),
                until: at(until),
                observed_at: at("12:00"),
                available_from: None,
                available_until: None,
                expected_samples: 0,
                nominal_period_ms: None,
            };
            let observation =
                Observation::SampleHistory { header: SampleHistoryHeader::Retained(history), scope: None };
            matches(observation, Selection::ResourceHistory { from: at("10:00"), until: at("11:00") })
        };
        assert!(read("10:00", "11:00"));
        assert!(!read("10:01", "11:00") && !read("10:00", "10:59"));
    }

    /// The end is on the server's clock, so it can be another one.
    #[test]
    fn a_log_begins_when_it_was_asked_to_or_earlier() {
        let read = |from: &str| {
            let history = EventHistoryDescription {
                from: at(from),
                until: at("10:59"),
                observed_at: at("11:00"),
                retained_from: None,
                read_until: None,
                next: None,
                history_complete: false,
                unavailable_error: None,
            };
            let asked = Selection::DeadlockHistory { from: at("10:00"), until: at("11:00"), after: None };
            matches(Observation::EventHistory { history, scope: None }, asked)
        };
        assert!(read("10:00") && read("09:59"));
        assert!(!read("10:01"));
    }
}
