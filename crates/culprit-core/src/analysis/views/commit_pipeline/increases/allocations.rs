//! Whole-census endpoint sums grant no file-incarnation, role-continuity or native-growth-event claim.
use super::{CommitPipelineReport, NativeReadContext, ObservationBounds, Original, Result, context, increase, instant};
use crate::telemetry::{SnapshotDataset, StorageRead};
use crate::{CommitPipelineIncrease, source_id};
use culprit_model::identity::{DatabaseIdentity, NativeIdentity, SharedResourceIdentity, SharedResourceKind};
use culprit_protocol::{CollectionTarget, SourcePartition};
struct Point<'a> {
    original: &'a Original<'a>,
    context: NativeReadContext,
    observed_at: String,
    database_id: String,
    log_allocated_bytes: String,
}
pub(super) fn append(originals: &[Original<'_>], report: &mut CommitPipelineReport) -> Result<()> {
    let points = points(originals, &report.context)?;
    for after in &points {
        if !is_first_after(&points, after, &report.observed_at) {
            continue;
        }
        let Some(before) = last_before(&points, after, &report.observed_at) else {
            continue;
        };
        if let Some(bytes) = increase(&after.log_allocated_bytes, &before.log_allocated_bytes) {
            report.increases.push(CommitPipelineIncrease::CatalogLogAllocationBytes {
                before: before.original.original.clone(),
                after: after.original.original.clone(),
                bytes,
            });
        }
    }
    Ok(())
}
fn points<'a>(originals: &'a [Original<'a>], primary: &NativeReadContext) -> Result<Vec<Point<'a>>> {
    let mut points = Vec::new();
    for original in originals {
        let Some(context) = context(original, primary) else {
            continue;
        };
        let Some(header) = original.source.observation.snapshot().filter(|header| {
            header.dataset == SnapshotDataset::Operational
                && header.sources.iter().any(|source| source.source == source_id::FILE_CAPACITY)
        }) else {
            continue;
        };
        if header.records == 0 {
            continue;
        }
        let read = original.operational()?;
        let storage = StorageRead::from_source(original.source, read.observations, true)?;
        let Some(totals) = storage.file_census().and_then(|read| read.totals()) else {
            continue;
        };
        let Some(log_allocated_bytes) = totals.log_catalog_allocated_bytes else { continue };
        points.push(Point {
            original,
            context,
            observed_at: totals.observed_at,
            database_id: totals.database_id.into(),
            log_allocated_bytes,
        });
    }
    Ok(points)
}
fn owner_matches(before: &NativeReadContext, after: &NativeReadContext) -> bool {
    before.same_local_database_owner(after)
        && ObservationBounds::new(&before.observed_until, &after.observed_from).is_some()
}
fn is_first_after(points: &[Point<'_>], wanted: &Point<'_>, at: &str) -> bool {
    let candidates = points
        .iter()
        .filter(|point| {
            point.context.target == wanted.context.target
                && point.context.partition == wanted.context.partition
                && ObservationBounds::new(at, &point.context.observed_from).is_some()
        })
        .collect::<Vec<_>>();
    let Some(first) = candidates
        .iter()
        .min_by(|left, right| instant(&left.context.observed_from).cmp(&instant(&right.context.observed_from)))
    else {
        return false;
    };
    first.original.original == wanted.original.original
        && candidates
            .iter()
            .filter(|point| instant(&point.context.observed_from) == instant(&first.context.observed_from))
            .count()
            == 1
}
fn last_before<'p, 'o>(points: &'p [Point<'o>], after: &Point<'_>, at: &str) -> Option<&'p Point<'o>> {
    let candidates = points
        .iter()
        .filter(|before| {
            before.original.original != after.original.original
                && owner_matches(&before.context, &after.context)
                && ObservationBounds::new(&before.context.observed_until, at).is_some()
                && before.database_id == after.database_id
                && instant(&before.observed_at)
                    .zip(instant(&after.observed_at))
                    .is_some_and(|(before, after)| before < after)
        })
        .collect::<Vec<_>>();
    let last = candidates
        .iter()
        .max_by(|left, right| instant(&left.context.observed_until).cmp(&instant(&right.context.observed_until)))?;
    (candidates
        .iter()
        .filter(|point| instant(&point.context.observed_until) == instant(&last.context.observed_until))
        .count()
        == 1)
        .then_some(*last)
}
#[cfg(test)]
mod tests {
    use super::{
        CollectionTarget, CommitPipelineIncrease, CommitPipelineReport, DatabaseIdentity, NativeIdentity,
        NativeReadContext, ObservationBounds, Original, Point, Result, SharedResourceIdentity, SharedResourceKind,
        SnapshotDataset, SourcePartition, StorageRead, context, increases, instant, is_first_after, last_before,
        owner_matches, points, source_id,
    };
    use crate::analysis::views::commit_pipeline::increases::increase;
    #[test]
    fn endpoint_owner_policy_preserves_unknown_or_changed_role_without_granting_native_admission() {
        let mut identity = DatabaseIdentity::server(
            crate::engine_ids::MSSQL,
            "sample",
            "fixture.invalid",
            1433,
            Some("original-database".into()),
        );
        identity.incarnation = Some("controlled-original-database-generation".into());
        let member = SharedResourceIdentity {
            engine: crate::engine_ids::MSSQL,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("original-machine"),
            native: NativeIdentity::new("original-instance"),
        };
        let before = NativeReadContext {
            target: identity.into(),
            partition: SourcePartition::InstanceLocal { member: Some(member), epoch: Some("original-process".into()) },
            observed_from: "2020-01-01T12:00:00Z".into(),
            observed_until: "2020-01-01T12:00:00.5Z".into(),
            database_writable: None,
        };
        let mut after = before.clone();
        after.observed_from = "2020-01-01T12:00:01Z".into();
        after.observed_until = after.observed_from.clone();
        assert!(before.has_qualified_local_owner());
        assert!(owner_matches(&before, &after));
        assert!(!after.matches_earlier_scope(&before), "quantity policy cannot become native role/admission proof");
        let mut known_before = before.clone();
        known_before.database_writable = Some(true);
        after.database_writable = Some(false);
        assert!(owner_matches(&known_before, &after));
        assert!(!after.matches_earlier_scope(&known_before));
        let mut unidentified = after.clone();
        let CollectionTarget::Database(database) = &mut unidentified.target else { panic!() };
        database.incarnation = None;
        assert!(!owner_matches(&known_before, &unidentified), "route labels cannot replace an original incarnation");
        after.partition = SourcePartition::Target;
        assert!(!owner_matches(&known_before, &after));
    }
}
