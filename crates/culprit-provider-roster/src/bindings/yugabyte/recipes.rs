//! Native YSQL declarations and dispatch use the same routes; PostgreSQL wire sharing grants no extra sources.

use crate::SourceProfileAdmission;
use crate::yugabyte::builtin_safety;
use crate::yugabyte::captures::{self, YugabytePageBinding};
use culprit_core::telemetry::*;
use culprit_model::error::{Error, ErrorCode, Result};
use culprit_read::{FrozenSource, SnapshotSource};

use culprit_yugabyte_host::native::{ReadApproval, YugabyteProvider};
use culprit_yugabyte_knowledge::reads::{Collection, Form, READS, Read};

fn collection(read: &Read) -> TelemetryCollection {
    match read.collection {
        Collection::Activity => TelemetryCollection::Activity,
        Collection::Dataset(dataset) => TelemetryCollection::Snapshot(dataset.map_native(NativeDataset::Yugabyte)),
    }
}
pub(super) fn selector(read: &Read) -> RecipeSelector {
    match read.form {
        Form::MaintenanceProgress => RecipeSelector::Focused(FocusedRecipeKind::MaintenanceProgress),
        Form::NodeWork => captures::NODE_WORK.selector(),
        _ => RecipeSelector::Collection(collection(read)),
    }
}
fn open_read(
    read: &'static Read,
    driver: &YugabyteProvider,
    request: &CollectionRequest,
    approval: ReadApproval,
) -> Result<Box<TelemetrySource>> {
    let budget = &request.budget;
    match read.form {
        Form::Activity => {
            let native = Box::new(driver.read_activity(budget, approval));
            Ok(Box::new(FrozenSource::bind(native, captures::bind_yugabyte_activity, request)?))
        }
        // Only somebody who looks at a statement asks for its progress.
        Form::MaintenanceProgress if approval.is_given() => Err(unsupported()),
        Form::MaintenanceProgress => {
            let origin = captures::yugabyte_progress_origin(request)?;
            let native = Box::new(driver.read_progress(origin.into_owned(), budget));
            Ok(Box::new(FrozenSource::bind(native, captures::bind_yugabyte_progress, request)?))
        }
        Form::NodeWork => {
            let native = driver.read_node_work(captures::node_work_request(request)?, budget, approval);
            Ok(Box::new(FrozenSource::bind(Box::new(native), captures::bind_yugabyte_node_work, request)?))
        }
        Form::Operational => {
            let native = driver.read_operational(budget, approval);
            Ok(Box::new(SnapshotSource::new(native, captures::YugabyteOperationalBinding, request)?))
        }
        Form::Pages(_) => {
            let pages = read.in_pages().ok_or_else(unsupported)?;
            let native = driver.read_page_stream(pages, budget, approval);
            Ok(Box::new(SnapshotSource::new(native, YugabytePageBinding, request)?))
        }
    }
}

fn bind_descriptor(read: &Read) -> RecipeDescriptor {
    let declared = &read.declared;
    RecipeDescriptor {
        id: declared.id.into(),
        version: declared.version,
        late_by_seconds: 0,
        purpose: declared.purpose,
        selector: selector(read),
        subjects: declared.subjects.to_vec(),
        budget: declared.limit.clone(),
        admission: RecipeAdmission::builtin(builtin_safety::policy(declared, selector(read))),
        keeps_seconds: None,
        uses: None,
    }
}
fn accepts(read: &Read, request: &CollectionRequest) -> bool {
    selector(read).matches(request) && read.declared.subjects.iter().any(|subject| subject.accepts(&request.subject))
}
fn bounded_request(read: &Read, request: &CollectionRequest) -> CollectionRequest {
    request.within(&read.declared.limit)
}

pub(super) fn declarations() -> Vec<RecipeDescriptor> {
    READS.iter().copied().map(bind_descriptor).collect()
}

fn registered(request: &CollectionRequest) -> Result<&'static Read> {
    request.validate()?;
    request.subject.require_database()?;
    READS.iter().copied().find(|read| accepts(read, request)).ok_or_else(unsupported)
}

pub(super) fn open(driver: &YugabyteProvider, request: &CollectionRequest) -> Result<Box<TelemetrySource>> {
    let read = registered(request)?;
    let bounded = bounded_request(read, request);
    bounded.budget.validate()?;
    open_read(read, driver, &bounded, ReadApproval::default())
}

/// A read that the collector starts on its own. It binds the node that it finds to its approval before it reads there.
pub(super) fn open_approved(
    driver: &YugabyteProvider,
    request: &CollectionRequest,
    profile: &SourceProfileAdmission,
) -> Result<Box<TelemetrySource>> {
    let read = registered(request)?;
    if bounded_request(read, request).budget != request.budget {
        return Err(unsupported());
    }
    let releases = profile.builtin_policy().map(builtin_safety::approved_releases).transpose()?;
    let approval = ReadApproval::new(profile.open_guard(request)?, releases);
    open_read(read, driver, request, approval)
}

fn unsupported() -> Error {
    Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported"))
}

#[cfg(test)]
pub(super) mod tests;
