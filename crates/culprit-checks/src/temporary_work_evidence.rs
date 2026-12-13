//! Native resource work has no inferred elapsed share, allocating operator or required memory limit.
use culprit_model::{Counter, Metric, Unit, catalog_key, format, t, workload::StatementTemporaryWork};
use culprit_protocol::reports::statement_work_report::TemporaryWorkExplanation;

pub struct TemporaryWorkEvidence<'a>(&'a StatementTemporaryWork);

pub fn evidence(work: &StatementTemporaryWork) -> Option<TemporaryWorkEvidence<'_>> {
    work.has_measurements().then_some(TemporaryWorkEvidence(work))
}

pub enum Measurement {
    Count(Counter),
    Number(f64, Unit),
}

pub fn measurements(
    evidence: &TemporaryWorkEvidence<'_>,
) -> Vec<(culprit_model::i18n::CatalogKey<'static>, Measurement)> {
    use Measurement::{Count, Number};
    let mut metrics = Vec::new();
    let count = |metrics: &mut Vec<_>, key, value: &Option<Counter>| {
        if let Some(value) = *value {
            metrics.push((key, Count(value)));
        }
    };
    match evidence.0 {
        StatementTemporaryWork::BlockIo {
            bytes_per_block,
            read_blocks,
            written_blocks,
            read_time_ms,
            write_time_ms,
            ..
        } => {
            count(&mut metrics, catalog_key!("view.temporary_work.read_blocks"), read_blocks);
            count(&mut metrics, catalog_key!("view.temporary_work.written_blocks"), written_blocks);
            if let Some(bytes) = bytes_per_block {
                metrics.push((catalog_key!("view.temporary_work.block_bytes"), Number(f64::from(*bytes), Unit::Bytes)));
            }
            for (value, label) in [
                (read_time_ms, catalog_key!("view.temporary_work.read_time")),
                (write_time_ms, catalog_key!("view.temporary_work.write_time")),
            ] {
                if let Some(value) = value {
                    metrics.push((label, Number(*value, Unit::Ms)));
                }
            }
        }
        StatementTemporaryWork::TableCreation { created_tables, disk_tables, sort_merge_passes, .. } => {
            count(&mut metrics, catalog_key!("view.temporary_work.created_tables"), created_tables);
            count(&mut metrics, catalog_key!("view.temporary_work.disk_tables"), disk_tables);
            count(&mut metrics, catalog_key!("view.temporary_work.merge_passes"), sort_merge_passes);
        }
        StatementTemporaryWork::SpaceUsage { bytes_per_page, usage_pages_total, .. } => {
            metrics.extend([
                (catalog_key!("view.temporary_work.usage_pages"), Number(*usage_pages_total, Unit::Pages)),
                (catalog_key!("view.temporary_work.page_bytes"), Number(f64::from(*bytes_per_page), Unit::Bytes)),
            ]);
        }
    }
    metrics
}

pub fn summary_message(evidence: &TemporaryWorkEvidence<'_>) -> culprit_model::i18n::Message {
    match evidence.0 {
        StatementTemporaryWork::BlockIo { .. } => culprit_model::message!("view.temporary_work.blocks.summary"),
        StatementTemporaryWork::TableCreation { .. } => culprit_model::message!("view.temporary_work.tables.summary"),
        StatementTemporaryWork::SpaceUsage { .. } => culprit_model::message!("view.temporary_work.space.summary"),
    }
}

pub fn words(evidence: &TemporaryWorkEvidence<'_>) -> (String, String, Vec<String>) {
    let (title, summary, qualification) = match evidence.0 {
        StatementTemporaryWork::BlockIo { .. } => (
            t!("view.temporary_work.blocks.title"),
            t!("view.temporary_work.blocks.summary"),
            t!("view.temporary_work.blocks.limit"),
        ),
        StatementTemporaryWork::TableCreation { .. } => (
            t!("view.temporary_work.tables.title"),
            t!("view.temporary_work.tables.summary"),
            t!("view.temporary_work.tables.limit"),
        ),
        StatementTemporaryWork::SpaceUsage { .. } => (
            t!("view.temporary_work.space.title"),
            t!("view.temporary_work.space.summary"),
            t!("view.temporary_work.space.limit"),
        ),
    };
    (title, summary, vec![qualification, t!("view.temporary_work.limit.cause")])
}

pub fn explain(work: &StatementTemporaryWork) -> Option<TemporaryWorkExplanation> {
    let evidence = evidence(work)?;
    let (title, summary, limitations) = words(&evidence);
    let metrics = measurements(&evidence)
        .into_iter()
        .map(|(key, value)| match value {
            Measurement::Count(count) => Metric::said_text(key, format::digits(count.get().to_string())),
            Measurement::Number(value, unit) => Metric::said(key, value, unit),
        })
        .collect();
    Some(TemporaryWorkExplanation {
        title,
        summary,
        metrics,
        limitations,
        investigation: t!("view.temporary_work.investigation"),
        verify: t!("view.temporary_work.verify"),
    })
}

#[cfg(test)]
mod tests;
