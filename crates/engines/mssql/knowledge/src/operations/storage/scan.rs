//! Settle each native source independently, then admit the complete storage envelope.
use super::{FILE_CAPACITY, OperationalRows, OperationalScan, SettledOperation};
use crate::{
    resources::space::read::{StorageRead, recognizes},
    row::invalid_data,
    sources::{SEQUENCE_CAPACITY, SUSPECT_PAGES},
    suspect_pages::SuspectPagesRead,
};
use culprit_model::{
    Coverage, Result, SourceFailure, StateSourceCoverage, coverage::UnreadCount, resources::SequenceCapacity,
};
use culprit_protocol::CollectionStop;

pub struct StorageScan {
    pub storage: Option<StorageRead>,
    pub sequences: Vec<SequenceCapacity>,
    pub suspect_pages: Option<SuspectPagesRead>,
    pub coverage: Coverage,
}

impl OperationalScan {
    pub fn into_evidence(self) -> StorageScan {
        let mut coverage = self.coverage;
        let mut sources = Vec::new();
        let mut observations = Vec::new();
        let mut sequences = Vec::new();
        for SettledOperation { source, result } in self.reads {
            if recognizes(source.name) {
                let unread = result.as_ref().map(|rows| rows.unread_counts().to_vec()).unwrap_or_default();
                let rows = result.and_then(|rows| rows.into_storage(source.name));
                sources.push(storage_outcome(source.name, &rows, &unread));
                if let Some(rows) = coverage.read_rows(source, rows) {
                    coverage.unread_counts(source, &unread);
                    observations.extend(rows);
                }
            } else if let Some(rows) = coverage.read(source, result) {
                let (count, part) = (rows.row_count(), rows.part());
                match rows {
                    OperationalRows::Sequences { rows, .. } if source.name == SEQUENCE_CAPACITY.name => {
                        sequences.extend(rows.into_iter().map(|reading| reading.capacity));
                    }
                    // The separate suspect-pages read was checked at settlement.
                    OperationalRows::SuspectPages(_) if source.name == SUSPECT_PAGES.name => {}
                    _ => {
                        coverage.source_failed(source, &invalid_data());
                        continue;
                    }
                }
                match part {
                    Some(part) => coverage.lacks(source, count, part),
                    None => coverage.completed(source, count),
                }
            }
        }
        let storage = self.context.and_then(|context| {
            let read =
                StorageRead { target: self.target, context, sources, observations, read_complete: self.read_complete };
            read.is_valid().then_some(read).ok_or_else(|| CollectionStop::InvalidPage.error())
        });
        let storage = match storage {
            Ok(read) => Some(read),
            Err(error) => {
                coverage.source_failed(&FILE_CAPACITY, &error);
                None
            }
        };
        StorageScan { storage, sequences, suspect_pages: self.suspect_pages, coverage }
    }
}

fn storage_outcome<Row>(source: &str, rows: &Result<Vec<Row>>, unread: &[UnreadCount]) -> StateSourceCoverage {
    match rows {
        Ok(rows) => {
            StateSourceCoverage::collected(source.into(), rows.len() as u32).with_unread_counts(unread.to_vec())
        }
        Err(error) => {
            let failure = SourceFailure::of(error, crate::rights::STATE.named);
            StateSourceCoverage::unavailable(source.into(), failure, Some(CollectionStop::from_error(error)))
        }
    }
}
