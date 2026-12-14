//! Bind retained SQL history pages and completion headers against their original request.

use super::resource_history::{bind_resource_header, bind_resource_sample};
use crate::telemetry::*;
use culprit_model::error::Result;
use culprit_model::time::SourceContinuity;
use culprit_mssql::deadlock_history::DeadlockHistoryHeader;
use culprit_mssql::resources::history::{ResourceHistoryHeader, ResourceHistorySample};
use culprit_protocol::{CollectionReadFields, DeadlockEvent, HistoryBinding, TelemetryStream};

pub struct ResourceHistoryBinding {
    request: CollectionRequest,
}

impl ResourceHistoryBinding {
    pub fn new(request: &CollectionRequest) -> Self {
        Self { request: request.clone() }
    }
}

impl HistoryBinding<BuiltinCaptureFiles, ResourceHistoryHeader, ResourceHistorySample, bool>
    for ResourceHistoryBinding
{
    fn source_streams(&self) -> &'static [TelemetryStream] {
        TelemetryCollection::ResourceHistory.source_streams()
    }

    fn describe(&self, header: ResourceHistoryHeader) -> Result<CollectionDescription> {
        let description = bind_resource_header(header);
        description
            .matches_request(&self.request)
            .map_err(|error| culprit_mssql::row::invalid_data().with_diagnostic_from(&error))?;
        Ok(description)
    }

    fn read_page(
        &self,
        page: CollectionReadFields<ResourceHistorySample, String>,
        _: &CollectionDescription,
    ) -> Result<CollectionRead> {
        Ok(match page {
            CollectionReadFields::Page { records, next_cursor } => CollectionRead::Page {
                records: records.into_iter().map(|sample| bind_resource_sample(sample).into()).collect(),
                next_cursor,
            },
            CollectionReadFields::Stopped(stop) => CollectionRead::Stopped(stop),
        })
    }

    fn finish(&self, confirmed: bool, _: &CollectionDescription) -> Result<SourceCompletion> {
        Ok(SourceCompletion::verified_if(confirmed))
    }
}

pub struct DeadlockHistoryBinding {
    request: CollectionRequest,
}

impl DeadlockHistoryBinding {
    pub fn new(request: &CollectionRequest) -> Self {
        Self { request: request.clone() }
    }
}

impl HistoryBinding<BuiltinCaptureFiles, DeadlockHistoryHeader, DeadlockEvent, bool> for DeadlockHistoryBinding {
    fn source_streams(&self) -> &'static [TelemetryStream] {
        TelemetryCollection::DeadlockHistory.source_streams()
    }

    fn describe(&self, header: DeadlockHistoryHeader) -> Result<CollectionDescription> {
        let description = CollectionDescription {
            target: header.target,
            partition: header.partition,
            source: culprit_model::coverage::sources::DEADLOCKS.into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::event_history(header.history),
        };
        description
            .matches_request(&self.request)
            .map_err(|error| culprit_mssql::row::invalid_data().with_diagnostic_from(&error))?;
        Ok(description)
    }

    fn read_page(
        &self,
        page: CollectionReadFields<DeadlockEvent, String>,
        _: &CollectionDescription,
    ) -> Result<CollectionRead> {
        Ok(match page {
            CollectionReadFields::Page { records, next_cursor } => CollectionRead::Page {
                records: records.into_iter().map(TelemetryRecord::Deadlock).collect(),
                next_cursor,
            },
            CollectionReadFields::Stopped(stop) => CollectionRead::Stopped(stop),
        })
    }

    fn finish(&self, confirmed: bool, _: &CollectionDescription) -> Result<SourceCompletion> {
        Ok(SourceCompletion::verified_if(confirmed))
    }
}

/// Charge the actual archive record, including its tagged envelope.
pub fn deadlock_record_size(row: &DeadlockEvent) -> Result<usize> {
    culprit_model::serialization::json_size(&TelemetryRecord::Deadlock(row.clone()), usize::MAX)
        .map_err(|_| culprit_mssql::row::invalid_data())
}
