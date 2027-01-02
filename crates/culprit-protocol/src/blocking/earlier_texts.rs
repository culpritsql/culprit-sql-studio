//! Reads that brought back the SQL of statements which a poll only names. The next case with one of these statements can
//! show its text at once.
use crate::DiagnosticCaptureRef;
use culprit_model::{OriginalDigest, UtcInstant};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;

/// Each of them stays in the collector's store until a later one replaces it, so there are only a few.
pub const MAX_EARLIER_READS: usize = 4;

/// One read, and which statements it has the text of.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct EarlierTexts {
    pub capture: DiagnosticCaptureRef,
    pub read_at: UtcInstant,
    /// A digest of the name and the hash that the server gave each statement. It is only compared.
    pub statements: BTreeSet<OriginalDigest>,
}

impl EarlierTexts {
    pub fn is_valid(&self) -> bool {
        self.capture.is_valid()
            && (1..=crate::activity::MAX_CHAIN_MEMBERS).contains(&self.statements.len())
            && self.statements.iter().all(OriginalDigest::is_valid)
    }
}

/// The newest read of a statement counts, and a read that adds nothing to the later ones goes.
pub(super) fn keep(kept: &mut Vec<EarlierTexts>, read: EarlierTexts) {
    if read.statements.is_empty() {
        return;
    }
    kept.iter_mut().for_each(|known| known.statements.retain(|statement| !read.statements.contains(statement)));
    kept.retain(|known| !known.statements.is_empty());
    if kept.len() >= MAX_EARLIER_READS {
        kept.remove(0);
    }
    kept.push(read);
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use culprit_model::{CaptureIdentity, identity::CaptureRevision};

    pub(in crate::blocking) fn read(id: &str, statements: &[char]) -> EarlierTexts {
        EarlierTexts {
            capture: DiagnosticCaptureRef {
                capture: CaptureIdentity {
                    observation_id: id.into(),
                    revision: Some(CaptureRevision {
                        outbox_id: "box".into(),
                        owner_epoch: "1".into(),
                        sequence: "1".into(),
                    }),
                },
                manifest_sha256: "1".repeat(64).into(),
                source_scope_id: "2".repeat(64),
            },
            read_at: UtcInstant::parse("2026-11-13T11:00:00Z").unwrap(),
            statements: statements.iter().map(|name| name.to_string().repeat(64).into()).collect(),
        }
    }

    fn ids(kept: &[EarlierTexts]) -> Vec<(&str, usize)> {
        kept.iter().map(|read| (read.capture.capture.observation_id.as_str(), read.statements.len())).collect()
    }

    #[test]
    fn a_later_read_of_the_same_statement_takes_the_place_of_an_earlier_one() {
        let mut kept = vec![];
        keep(&mut kept, read("first", &['a', 'b']));
        keep(&mut kept, read("second", &['b', 'c']));
        assert_eq!(ids(&kept), [("first", 1), ("second", 2)]);
        keep(&mut kept, read("empty", &[]));
        keep(&mut kept, read("third", &['a']));
        assert_eq!(ids(&kept), [("second", 2), ("third", 1)]);
        assert!(kept.iter().all(EarlierTexts::is_valid) && !read("empty", &[]).is_valid());
    }

    #[test]
    fn the_oldest_read_goes_when_there_are_too_many() {
        let mut kept = vec![];
        for name in 'a'..='f' {
            keep(&mut kept, read(&name.to_string(), &[name]));
        }
        assert_eq!(ids(&kept), [("c", 1), ("d", 1), ("e", 1), ("f", 1)]);
    }
}
