//! Exercise both pool temperatures through the installed Activity route.

use super::*;
use culprit_model::{
    NativeActivityIdentity, error::PressureReading, error::Result, error_detail::CollectionStop,
    identity::SharedResourceIdentity,
};
use culprit_protocol::{
    CollectionBudget, CollectionStatus, CollectionSubject, SourcePartition, SourceShutdown, TelemetryStream,
};
const SATURATION_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

#[derive(Debug, Clone)]
pub(super) struct StarvationBurstStart {
    pub instance: SharedResourceIdentity,
    pub waiter_id: NativeActivityIdentity,
    pub parallel_id: NativeActivityIdentity,
    pub warm_open_queries: u32,
    pub starved_probe_status: CollectionStatus,
    pub starved_probe_shutdown: SourceShutdown,
}

pub(super) async fn start(
    fixture: &mut WorkerStarvationFixture<'_>,
    cancellation: &CancellationToken,
) -> Result<StarvationBurstStart> {
    native_test_support::require_active(cancellation)?;
    let (main_endpoint, isolated_endpoint) = fixture.probe_endpoints()?;
    let main = FixtureSource::new(&main_endpoint);
    let isolated = FixtureSource::new(&isolated_endpoint);
    let warm_req = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_activity(),
        budget: CollectionBudget {
            max_queries: 10,
            statement_timeout_ms: 2_000,
            total_timeout_ms: 4_000,
            ..CollectionBudget::default()
        },
    };
    let main_warm = main.open(&warm_req).inspect_err(|err| report_failure("open main warm reader", err))?;
    let (warm_desc, _) = warm_activity(main_warm).await.inspect_err(|err| report_failure("warm main reader", err))?;
    let SourcePartition::InstanceLocal { member: Some(instance), .. } = warm_desc.partition else {
        return Err(CollectionStop::InvalidPage.error());
    };

    let warm_src = isolated.open(&warm_req).inspect_err(|err| report_failure("open isolated warm reader", err))?;
    let (_, warm_open_queries) =
        warm_activity(warm_src).await.inspect_err(|err| report_failure("warm isolated reader", err))?;

    let (waiter_id, parallel_id) = fixture.start_actors(cancellation).await?;
    native_test_support::require_active(cancellation)?;
    let starved_req = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_activity(),
        budget: CollectionBudget {
            max_queries: 10,
            statement_timeout_ms: 250,
            total_timeout_ms: 380,
            ..CollectionBudget::default()
        },
    };
    // SQL Server adds workers one by one until it reaches the cap, and a scheduler may still have a free one.
    let deadline = tokio::time::Instant::now() + SATURATION_TIMEOUT;
    let (starved_probe_status, starved_probe_shutdown) = loop {
        native_test_support::require_active(cancellation)?;
        let mut source = isolated.open(&starved_req).inspect_err(|err| report_failure("open starved reader", err))?;
        let status = match source.describe().await {
            Ok(_) => CollectionStatus::Complete,
            Err(err) => CollectionStatus::Incomplete(CollectionStop::from_error(&err)),
        };
        let shutdown = source.close().await;
        if status != CollectionStatus::Complete || tokio::time::Instant::now() > deadline {
            break (status, shutdown);
        }
    };
    if starved_probe_status == CollectionStatus::Complete {
        eprintln!("schedulers after the last probe: {:#?}", fixture.scheduler_loads().await);
    }
    Ok(StarvationBurstStart {
        instance,
        waiter_id,
        parallel_id,
        warm_open_queries,
        starved_probe_status,
        starved_probe_shutdown,
    })
}

/// What the server says about its load when all columns of a database are read during the shortage. That read isn't approved, so
/// it counts as using everything. An approved one that needs a single worker goes on.
pub(super) async fn database_read(
    fixture: &WorkerStarvationFixture<'_>,
    cancellation: &CancellationToken,
) -> Result<PressureReading> {
    let selection = CollectionSelection::plain_snapshot(SnapshotDataset::Columns);
    let request = capture_request(CollectionSubject::Database, selection)?;
    let source = FixtureSource::new(&fixture.endpoint()?);
    let deadline = tokio::time::Instant::now() + SATURATION_TIMEOUT;
    loop {
        native_test_support::require_active(cancellation)?;
        let mut read = source.open(&request)?;
        let described = read.describe().await;
        let shutdown = read.close().await;
        if shutdown != SourceShutdown::Quiescent {
            return Err(CollectionStop::CancellationUnconfirmed.error());
        }
        let Err(error) = described else {
            panic!("a server without a free worker let a read go on that isn't approved")
        };
        // A statement can also end while it waits for its own worker. Then nobody has seen the load.
        if let Some(reading) = error.diagnostic().and_then(|diagnostic| diagnostic.pressure.clone()) {
            return Ok(reading);
        }
        if tokio::time::Instant::now() > deadline {
            return Err(error);
        }
    }
}

async fn warm_activity(mut source: Box<TelemetrySource>) -> Result<(CollectionDescription, u32)> {
    let result = async {
        let description = source.describe().await?;
        source.read_page(TelemetryStream::ActivityObservations, None).await?;
        if source.finish().await? != SourceCompletion::Verified {
            return Err(CollectionStop::InvalidPage.error());
        }
        Ok((description, source.query_count()))
    }
    .await;
    let shutdown = source.close().await;
    if shutdown != SourceShutdown::Quiescent {
        return result.and(Err(CollectionStop::CancellationUnconfirmed.error()));
    }
    result
}
