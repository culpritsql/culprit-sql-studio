//! What a read makes of an archive that no longer holds what was written there. A test changes something and serves it.
//! These assertions know what was written, so they find out by themselves what is missing, and say what may become of it.
use super::*;
use culprit_core::evidence::{EvidenceCapture, EvidenceCaptureMetadata, NativeRange};
use culprit_evidence::delivery::{evidence::RowReceipt, recovery::RecoveryRead};
use culprit_model::json_changes::json_changes;
use culprit_protocol::{EvidenceGap, EvidenceGapReason};
use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Deref,
    sync::atomic::Ordering,
};

/// What the collector wrote of one capture.
pub struct Written<'a> {
    pub range: &'a CommittedRange,
    pub recovery: &'a Recovery,
    pub catalog: &'a dyn ProjectionCatalog,
    pub rows: &'a [Vec<Value>],
    /// The row that says that the capture has arrived.
    pub completion: &'a [Value],
}

pub trait Archive {
    fn written(&self) -> Written<'_>;
    /// The row of completion as the archive has it now.
    fn completion(&self) -> &[Value];
    /// Answers the next read.
    fn serve(&self, completion: &[Value], pages: Vec<Vec<Vec<Value>>>);
    fn reader(&self) -> impl Deref<Target = EvidenceReader>;
}

/// Opens originals in the recovery store only if the budget has room for them.
async fn read(
    archive: &impl Archive,
    families: &[EvidenceFamily],
    budget: EvidenceReadBudget,
) -> culprit_model::Result<EvidenceCapture> {
    let written = archive.written();
    let recovery = budget.recovery_payloads.map(|_| written.recovery as &dyn RecoveryRead<NativeRange>);
    archive.reader().read_capture(written.range, families, budget, recovery).await
}

/// The batch and the ordinal of a row.
type Place = (String, u32);

#[derive(Clone, Debug, PartialEq)]
enum Shown {
    /// The row whose receipt is in the manifest of the capture.
    Original(Value),
    Gap(TelemetryStream, EvidenceGapReason),
}

/// An answer without what it cost.
#[derive(Clone, Debug, PartialEq)]
struct Answer {
    /// What it says of the capture.
    capture: Value,
    about_all: Vec<EvidenceGap>,
    rows: BTreeMap<Place, Shown>,
}

impl Answer {
    fn of(range: &CommittedRange, capture: &EvidenceCapture) -> Self {
        let mut told = serde_json::to_value(capture).unwrap();
        for part in ["records", "gaps", "metrics"] {
            told.as_object_mut().unwrap().remove(part).unwrap();
        }
        let receipts: BTreeMap<Place, &RowReceipt> = range
            .manifest()
            .batches
            .iter()
            .flat_map(|batch| batch.rows.iter().map(|row| ((batch.batch_id.clone(), row.key.row_ordinal), row)))
            .collect();
        let mut rows = BTreeMap::new();
        for record in capture.records() {
            let place = (record.batch_id().to_owned(), record.row_ordinal());
            let receipt = RowReceipt::from_export(record.row(), record.row_ordinal()).unwrap();
            assert_eq!(&receipt, receipts[&place], "every row of an answer is an original");
            let original = Shown::Original(serde_json::to_value(record).unwrap());
            assert!(rows.insert(place, original).is_none(), "one place, one row");
        }
        let mut about_all = Vec::new();
        for gap in capture.gaps() {
            let Some(place) = gap.batch_id.clone().zip(gap.row_ordinal) else {
                about_all.push(gap.clone());
                continue;
            };
            let shown = Shown::Gap(gap.stream.unwrap(), gap.reason);
            assert!(rows.insert(place, shown).is_none(), "a gap never has a row too");
        }
        Self { capture: told, about_all, rows }
    }
}

/// What a batch has at each of its places, and what the archive serves instead.
struct Batch<'a> {
    id: &'a str,
    stream: TelemetryStream,
    schema: &'a dyn RowProjection,
    written: Vec<&'a [Value]>,
    served: Vec<&'a [Value]>,
}

impl Batch<'_> {
    /// The place that a row says it has.
    fn claimed(&self, row: &[Value]) -> Option<usize> {
        let ordinal = usize::try_from(row.get(column(self.schema, "RowOrdinal"))?.as_u64()?).ok()?;
        ordinal.checked_sub(1).filter(|place| *place < self.written.len())
    }

    /// The places of which nothing that was written is left, and what a read says of each. A changed row can name another
    /// place than its own.
    fn lost(&self) -> Vec<(Place, Shown)> {
        let is_left = |place: usize| self.served.contains(&self.written[place]);
        let changed = self.served.iter().filter(|row| !self.written.contains(row));
        let claimed: Vec<_> = changed.map(|row| self.claimed(row).filter(|place| !is_left(*place))).collect();
        let lost = (0..self.written.len()).filter(|place| !is_left(*place));
        lost.map(|place| {
            let is_changed = claimed.contains(&None) || claimed.contains(&Some(place));
            let reason = if is_changed { EvidenceGapReason::Damaged } else { EvidenceGapReason::MissingRows };
            ((self.id.to_owned(), place as u32 + 1), Shown::Gap(self.stream, reason))
        })
        .collect()
    }
}

fn column(schema: &dyn RowProjection, name: &str) -> usize {
    schema.columns().iter().position(|column| column.name == name).unwrap()
}

/// The batches of these families in the order in which they are read. `served` stands row by row for what was written of
/// the whole capture, or only of these families. The rows that it doesn't reach are as they were written.
fn batches<'a>(written: &Written<'a>, families: &[EvidenceFamily], served: &'a [Vec<Value>]) -> Vec<Batch<'a>> {
    let batches = &written.range.manifest().batches;
    let of_batch = |id: &str, stream| {
        let schema = written.catalog.schema(stream).unwrap();
        let batch_id = column(schema, "BatchId");
        let is_of = |row: &&Vec<Value>| row.get(batch_id).and_then(Value::as_str) == Some(id);
        (schema, written.rows.iter().filter(is_of).collect::<Vec<_>>())
    };
    let read: Vec<_> = families
        .iter()
        .flat_map(|family| batches.iter().filter(move |batch| batch.stream == family.stream()))
        .filter(|batch| batch.delivery_required && !batch.rows.is_empty())
        .map(|batch| (batch, of_batch(&batch.batch_id, batch.stream)))
        .collect();
    let selected: Vec<_> = if served.len() == written.rows.len() {
        written.rows.iter().collect()
    } else {
        read.iter().flat_map(|(_, (_, rows))| rows.iter().copied()).collect()
    };
    assert!(served.len() <= selected.len(), "each row that is served stands for one that was written");
    let instead_of = |row: &'a Vec<Value>| -> &'a [Value] {
        let place = selected.iter().position(|selected| std::ptr::eq(*selected, row));
        place.and_then(|place| served.get(place)).unwrap_or(row)
    };
    read.iter()
        .map(|(batch, (schema, rows))| {
            let written: Vec<_> = rows.iter().map(|row| row.as_slice()).collect();
            let served = rows.iter().map(|row| instead_of(row)).collect();
            let batch = Batch { id: &batch.batch_id, stream: batch.stream, schema: *schema, written, served };
            let places: Vec<_> = batch.written.iter().map(|row| batch.claimed(row).unwrap()).collect();
            assert_eq!(places, (0..batch.written.len()).collect::<Vec<_>>(), "the rows were written in this order");
            batch
        })
        .collect()
}

fn pages<'a>(rows: impl Iterator<Item = &'a Vec<&'a [Value]>>) -> Vec<Vec<Vec<Value>>> {
    rows.map(|rows| rows.iter().map(|row| row.to_vec()).collect()).collect()
}

/// What was changed, for the message of a failure.
fn changes(schema: &dyn RowProjection, was: &[Value], is: &[Value], found: &mut Vec<String>) {
    for ((column, was), is) in schema.columns().iter().zip(was).zip(is) {
        found.extend(json_changes(&column.name, was, is));
    }
}

fn unhurried(recovery_payloads: Option<RecoveryPayloadBudget>) -> EvidenceReadBudget {
    EvidenceReadBudget { timeout_ms: 10_000, recovery_payloads, ..Default::default() }
}

/// Whether the original in the recovery store can still fill this gap.
fn has_an_original(shown: &Shown) -> bool {
    use EvidenceGapReason::{Damaged, DetailInRecovery, NativeRepresentationRequired};
    matches!(shown, Shown::Gap(_, Damaged | DetailInRecovery | NativeRepresentationRequired))
}

/// The role vocabulary is scoped to the engine. A label alone cannot establish the owner.
pub async fn assert_primary_role_requires_its_owner(archive: &impl Archive, missing: Value) {
    let written = archive.written();
    let role = column(written.catalog.schema(TelemetryStream::ResourceSamples).unwrap(), "ReplicaRole");
    let stored: Value = serde_json::from_str(written.rows[0][role].as_str().unwrap()).unwrap();
    assert_eq!(stored, json!({"engine": "mssql", "role": "primary"}));

    for changed in [
        json!({"engine": "mssql", "role": "named-replica"}),
        json!({"engine": "sqlite", "role": "primary"}),
        json!({"source": "mssql-db-resource-stats", "role": "primary"}),
    ] {
        let mut rows = written.rows.to_vec();
        rows[0][role] = Value::String(changed.to_string());
        assert_changes_cost_only_themselves(archive, &[EvidenceFamily::ResourceSamples], &rows).await;
    }
    let mut rows = written.rows.to_vec();
    rows[0][role] = missing;
    assert_changes_cost_only_themselves(archive, &[EvidenceFamily::ResourceSamples], &rows).await;
}

/// Whatever was changed costs only itself, and nothing of it gets into an answer:
///
/// - A changed row is named as damaged, with its batch and its place. Every other row of the capture is there.
/// - A changed row of completion is damage of the whole capture. What the answer says of the capture is what was written.
/// - The recovery store isn't opened for it. If the reader may open originals, it opens the ones that it lacks, and the
///   answer has the original in the place of each damaged row.
pub async fn assert_changes_cost_only_themselves(
    archive: &impl Archive,
    families: &[EvidenceFamily],
    served: &[Vec<Value>],
) {
    let written = archive.written();
    let (range, recovery) = (written.range, written.recovery);
    let batches = batches(&written, families, served);
    let opened = || recovery.object_reads.load(Ordering::SeqCst);
    let before = opened();

    let mut changed = Vec::new();
    changes(written.catalog.publication(), written.completion, archive.completion(), &mut changed);
    for batch in &batches {
        let rows = batch.written.iter().zip(&batch.served);
        rows.for_each(|(was, is)| changes(batch.schema, was, is, &mut changed));
    }
    let changed = changed.join(", ");

    archive.serve(written.completion, pages(batches.iter().map(|batch| &batch.written)));
    let whole = Answer::of(range, &read(archive, families, unhurried(None)).await.unwrap());
    let lost: BTreeMap<_, _> = batches.iter().flat_map(Batch::lost).collect();
    let is_uncertain = archive.completion() != written.completion;
    assert!(is_uncertain || !lost.is_empty(), "the archive has everything that was written");
    let mut expected = whole.clone();
    expected.rows.extend(lost);
    if is_uncertain {
        expected.about_all.insert(0, damaged_capture());
    }

    let served = pages(batches.iter().map(|batch| &batch.served));
    archive.serve(archive.completion(), served.clone());
    let answer = read(archive, families, unhurried(None)).await;
    let answer = answer.unwrap_or_else(|error| panic!("{changed}: {error:?}"));
    assert_eq!(Answer::of(range, &answer), expected, "{changed}");
    assert_eq!(opened(), before, "{changed}: no original was asked for");

    let fault = std::mem::replace(&mut *recovery.fault.lock().unwrap(), Fault::None);
    archive.serve(archive.completion(), served);
    let answer = read(archive, families, unhurried(Some(RecoveryPayloadBudget::default()))).await;
    *recovery.fault.lock().unwrap() = fault;
    let answer = Answer::of(range, &answer.unwrap_or_else(|error| panic!("{changed}: {error:?}")));
    let mut objects = BTreeSet::new();
    for (place, shown) in expected.rows.iter_mut().filter(|(_, shown)| has_an_original(shown)) {
        objects.insert(&place.0);
        *shown = match &whole.rows[place] {
            as_written @ Shown::Original(_) => as_written.clone(),
            // The archive never had it in full. `Answer::of` has compared it with its receipt.
            Shown::Gap(..) => answer.rows[place].clone(),
        };
        assert!(matches!(shown, Shown::Original(_)), "{changed}: the original at {place:?}");
    }
    assert_eq!(opened(), before + objects.len(), "{changed}: only the originals that were missing");
    assert_eq!(answer, expected, "{changed}: with the originals");
}

/// The archive has another copy of a row, which was changed. The good one is enough, whichever comes first.
pub async fn assert_one_good_copy_is_enough(archive: &impl Archive, families: &[EvidenceFamily], copy: &[Value]) {
    let written = archive.written();
    let batches = batches(&written, families, written.rows);
    assert!(batches.iter().all(|batch| !batch.written.contains(&copy)), "the copy is a good one too");
    let is_of = |batch: &&Batch| copy.get(column(batch.schema, "BatchId")).and_then(Value::as_str) == Some(batch.id);
    let batch = batches.iter().find(is_of).unwrap();
    let place = batch.claimed(copy).unwrap();
    let mut answers = Vec::new();
    for copies in [vec![], vec![place], vec![place + 1]] {
        let served = batches.iter().map(|served| {
            let mut rows = served.written.clone();
            copies.iter().filter(|_| served.id == batch.id).for_each(|at| rows.insert(*at, copy));
            rows
        });
        archive.serve(written.completion, pages(served.collect::<Vec<_>>().iter()));
        answers.push(Answer::of(written.range, &read(archive, families, unhurried(None)).await.unwrap()));
    }
    assert!(answers.iter().all(|answer| answer == &answers[0]), "{answers:?}");
}

/// What another copy in a real archive makes of an answer, if the copy says something else.
pub enum Contradicts {
    /// The good row is enough.
    ARow,
    /// What the answer says of the capture and its rows is what was written, but the capture is damaged.
    TheCompletion,
}

pub fn assert_a_copy_costs_only_itself(
    range: &CommittedRange,
    contradicts: Contradicts,
    before: &EvidenceCapture,
    after: &EvidenceCapture,
) {
    let mut expected = Answer::of(range, before);
    match contradicts {
        Contradicts::ARow => {
            let returned = before.metrics().returned_rows + 1;
            assert_eq!(after.metrics().returned_rows, returned, "the archive has the copy and it's another one");
        }
        Contradicts::TheCompletion => expected.about_all.insert(0, damaged_capture()),
    }
    assert_eq!(Answer::of(range, after), expected);
}

/// What a reader is told if it can't be sure of the whole capture.
pub fn damaged_capture() -> EvidenceGap {
    EvidenceGap { stream: None, batch_id: None, row_ordinal: None, reason: EvidenceGapReason::Damaged }
}

/// The same for what a capture says of itself, asked without its rows.
pub fn assert_only_the_completion_is_damaged(written: &EvidenceCaptureMetadata, changed: &EvidenceCaptureMetadata) {
    let told = |metadata: &EvidenceCaptureMetadata| {
        json!([
            metadata.range_id(),
            metadata.recovery_manifest_sha256(),
            metadata.capture_manifest_sha256(),
            metadata.source(),
            metadata.capture(),
            metadata.collected_from(),
            metadata.collected_until(),
            metadata.source_queries(),
            metadata.source_read_metrics(),
        ])
    };
    assert_eq!(told(changed), told(written));
    assert!(written.is_read_complete());
    assert_eq!(changed.gaps(), [damaged_capture()]);
}

/// The rows that need their original get nothing from an original that isn't what was sealed, also not its first rows. If
/// the recovery store itself fails, the read fails.
pub async fn assert_broken_originals_give_nothing(archive: &impl Archive, families: &[EvidenceFamily]) {
    let written = archive.written();
    let (range, recovery) = (written.range, written.recovery);
    let batches = batches(&written, families, written.rows);
    let serve = || archive.serve(written.completion, pages(batches.iter().map(|batch| &batch.written)));
    serve();
    let mut expected = Answer::of(range, &read(archive, families, unhurried(None)).await.unwrap());
    let mut objects = BTreeSet::new();
    for (place, shown) in expected.rows.iter_mut().filter(|(_, shown)| has_an_original(shown)) {
        let Shown::Gap(_, reason) = shown else { unreachable!() };
        *reason = EvidenceGapReason::Damaged;
        objects.insert(place.0.clone());
    }
    assert!(!objects.is_empty(), "no row of this capture needs its original");
    for (fault, opened) in [(Fault::Corrupt, objects.len()), (Fault::Truncate, objects.len()), (Fault::LateError, 1)] {
        let before = recovery.object_reads.load(Ordering::SeqCst);
        *recovery.fault.lock().unwrap() = fault;
        serve();
        let answer = read(archive, families, unhurried(Some(RecoveryPayloadBudget::default()))).await;
        if matches!(fault, Fault::LateError) {
            assert!(answer.is_err());
        } else {
            assert_eq!(Answer::of(range, &answer.unwrap()), expected);
        }
        assert_eq!(recovery.object_reads.load(Ordering::SeqCst), before + opened);
    }
}
