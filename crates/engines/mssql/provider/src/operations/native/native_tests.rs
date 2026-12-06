//! Execute the unchanged storage templates only on the existing explicit disposable endpoint.
use super::*;
use crate::{
    read::measurement::{MeasuredRead, shutdown_state},
    test_support::{
        OwnedSourceFixture,
        owned_case::{finish_case, until_cancelled},
        receipt_directory, save_cost_receipt,
    },
};
use culprit_model::{Result, StateSourceCoverage, plan::digest};
use culprit_protocol::{CollectionBudget, CollectionStop, CollectionTarget, ObservationReadContext, SourceShutdown};
use culprit_read::cancellation::CollectionCancellation;
use futures_util::FutureExt;
use serde::Serialize;
use serde_json::json;
use std::{collections::BTreeSet, panic::AssertUnwindSafe, path::Path, time::Duration};
use tokio::time::Instant;

const CASE_TIMEOUT: Duration = Duration::from_secs(60);
const SOURCE_KINDS: [Kind; 3] = [Kind::Log, Kind::Filegroups, Kind::Temp];
const MAX_STORAGE_RETAINED_ROWS: usize = 30_000;

#[derive(Serialize)]
struct NativeStorageProjection {
    target: CollectionTarget,
    context: ObservationReadContext,
    sources: Vec<StateSourceCoverage>,
    row_keys: Vec<(String, String)>,
    read_complete: bool,
}

impl NativeStorageProjection {
    fn is_valid(&self) -> bool {
        if !self.target.is_valid()
            || !self.context.is_valid()
            || self.sources.is_empty()
            || self.sources.len() > SOURCE_KINDS.len()
            || self.row_keys.len() > MAX_STORAGE_RETAINED_ROWS
        {
            return false;
        }
        let mut source_names = BTreeSet::new();
        if self.sources.iter().any(|source| !source.is_valid() || !source_names.insert(source.source.as_str())) {
            return false;
        }
        let mut keys = BTreeSet::new();
        for (source, key) in &self.row_keys {
            if key.is_empty()
                || !source_names.contains(source.as_str())
                || !keys.insert((source.as_str(), key.as_str()))
            {
                return false;
            }
        }
        self.sources.iter().all(|source| {
            let count = self.row_keys.iter().filter(|(name, _)| name == &source.source).count() as u32;
            count <= source.records && (!self.read_complete || count == source.records)
        })
    }
}

#[tokio::test]
#[ignore = "requires the explicit nonce-owned loopback MSSQL fixture and fresh CULPRIT_NATIVE_COST_RECEIPT_DIR; select operations::native::native_tests explicitly; no DDL, DML or workload is created"]
async fn owned_exact_storage_queries_retain_integer_units_visible_files_and_confirmed_close() {
    let directory = receipt_directory();
    let cancellation = CollectionCancellation::default();
    let started = Instant::now();
    let (expired, outcome) = finish_case(
        started + CASE_TIMEOUT,
        &cancellation,
        AssertUnwindSafe(run(&directory, &cancellation)).catch_unwind(),
    )
    .await;
    save_cost_receipt(&directory, "storage-native-outcome", &json!({
        "case_deadline_exceeded":expired,"cancellation_requested":cancellation.is_cancelled(),
        "completed":!expired && matches!(&outcome,Ok(Ok(()))),
        "full_case_client_elapsed_ms":started.elapsed().as_secs_f64()*1000.0,
        "production_admission":"unqualified","native_cpu_io_cost_qualified":false,
        "cleanup":"same source owner closes or fences before outcome; supervisor owns disposable endpoint teardown; no schema objects or workload workers created",
    })).expect("private owned storage outcome receipt");
    match outcome {
        Ok(result) => result.expect("actual exact storage templates"),
        Err(panic) => std::panic::resume_unwind(panic),
    }
    assert!(!expired, "the original owner settled; a late result is not successful qualification");
}

async fn run(directory: &Path, cancellation: &CollectionCancellation) -> Result<()> {
    let fixture = OwnedSourceFixture::open("culprit-storage-source").await?;
    if cancellation.is_cancelled() {
        return Err(CollectionStop::Cancelled.error());
    }
    let budget = CollectionBudget {
        max_queries: SOURCE_KINDS.len() as u32,
        page_bytes: 8 * 1024 * 1024,
        statement_timeout_ms: 1500,
        total_timeout_ms: 10_000,
        ..Default::default()
    };
    let mut io = crate::test_support::measured_read(
        fixture.pool.clone(),
        fixture.port,
        fixture.password().expose_secret(),
        &fixture.database,
        budget,
    )
    .await?;
    let file_template = digest(Kind::Filegroups.sql().as_bytes());
    let target = io.scope().target.clone();
    let started = Instant::now();
    let mut watch = None;
    let outcome = AssertUnwindSafe(async {
        watch = Some(io.watch_template(&file_template)?);
        until_cancelled(cancellation, project(&mut io, target)).await
    })
    .catch_unwind()
    .await;
    let shutdown = io.close().await;
    let quiet = io.is_quiet().await;
    let saved = save_cost_receipt(
        directory,
        "storage-native-queries",
        &json!({
            "scope":io.scope(),"accounting":io.report(),"source_queries":io.queries(),
            "observations":outcome.as_ref().ok().and_then(|result|result.as_ref().ok()),
            "error":outcome.as_ref().ok().and_then(|result|result.as_ref().err()).map(|error|error.code),
            "error_detail":outcome.as_ref().ok().and_then(|result|result.as_ref().err()).and_then(|error|error.detail),
            "panicked":outcome.is_err(),"shutdown":shutdown_state(shutdown),
            "independently_observed_quiet":quiet.as_ref().ok(),
            "file_template_active_observed":watch.as_ref().map(|watch|watch.was_active()),
            "exact_template_cancellation":"unexercised; fast completion is not an active cancellation proof",
            "full_source_including_observer_client_elapsed_ms":started.elapsed().as_secs_f64()*1000.0,
            "production_admission":"unqualified","native_cpu_io_cost_qualified":false,
            "limitations":"owned endpoint compatibility only; sampled grants are not peaks or no-grant proof; row caps bound retained output, not server enumeration; no Azure or Managed Instance qualification",
        }),
    );
    if let Err(error) = &saved {
        eprintln!("storage native receipt write failed: {:?}", error.code);
    }
    let result = match outcome {
        Ok(result) => result,
        Err(panic) => {
            std::panic::resume_unwind(panic);
        }
    };
    if shutdown != SourceShutdown::Quiescent {
        return Err(CollectionStop::CancellationUnconfirmed.error());
    }
    let read = result?;
    saved?;
    if !quiet? {
        return Err(CollectionStop::CancellationUnconfirmed.error());
    }
    if !read.is_valid() || io.queries() != SOURCE_KINDS.len() as u32 || io.report()["measurement_complete"] != true {
        return Err(invalid_data());
    }
    let metrics = io.source_metrics().ok_or_else(invalid_data)?;
    for kind in SOURCE_KINDS {
        let template = digest(kind.sql().as_bytes());
        if !metrics
            .client
            .templates
            .iter()
            .any(|metric| metric.template_id == template && metric.completed_tasks == 1 && metric.failures == 0)
        {
            return Err(invalid_data());
        }
    }
    Ok(())
}

async fn project(io: &mut MeasuredRead, target: CollectionTarget) -> Result<NativeStorageProjection> {
    let started = std::time::SystemTime::now();
    let mut sources = Vec::new();
    let mut row_keys = Vec::new();
    let mut seen_keys = BTreeSet::new();
    let target_database = target.database().map(|database| database.database.as_str());
    for kind in SOURCE_KINDS {
        let source_name = kind.source().name;
        let facts = read(io, kind, MAX_OPERATION_ROWS).await?;
        let count = facts.row_count();
        match &facts {
            Facts::Spaces(spaces) => {
                for row in spaces {
                    if row.key.is_empty()
                        || !row.space.is_valid()
                        || row.space.database.as_deref().is_some_and(|database| target_database != Some(database))
                        || !seen_keys.insert((source_name.to_owned(), row.key.clone()))
                    {
                        return Err(invalid_data());
                    }
                    row_keys.push((source_name.to_owned(), row.key.clone()));
                }
            }
            Facts::Files { spaces, files } => {
                if kind == Kind::Filegroups && files.is_empty() {
                    return Err(invalid_data());
                }
                for row in spaces {
                    if row.key.is_empty()
                        || !row.space.is_valid()
                        || row.space.database.as_deref().is_some_and(|database| target_database != Some(database))
                        || !seen_keys.insert((source_name.to_owned(), row.key.clone()))
                    {
                        return Err(invalid_data());
                    }
                    row_keys.push((source_name.to_owned(), row.key.clone()));
                }
                for file in files {
                    let key = file.key()?;
                    if key.is_empty()
                        || !file.is_valid()
                        || !file.fits_target(&target)
                        || target_database != Some(file.database.as_str())
                        || !seen_keys.insert((source_name.to_owned(), key.clone()))
                    {
                        return Err(invalid_data());
                    }
                    row_keys.push((source_name.to_owned(), key));
                }
            }
            Facts::Sequences(sequences) => {
                for row in sequences {
                    if row.key.is_empty() || !seen_keys.insert((source_name.to_owned(), row.key.clone())) {
                        return Err(invalid_data());
                    }
                    row_keys.push((source_name.to_owned(), row.key.clone()));
                }
            }
            Facts::SuspectPages(_) => return Err(invalid_data()),
        }
        sources.push(StateSourceCoverage::collected(source_name.into(), count as u32));
    }
    let read = NativeStorageProjection {
        target,
        context: ObservationReadContext::collector(started, std::time::SystemTime::now())?,
        sources,
        row_keys,
        read_complete: true,
    };
    read.is_valid().then_some(read).ok_or_else(invalid_data)
}
