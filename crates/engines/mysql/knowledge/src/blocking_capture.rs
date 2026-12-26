//! Held native participants and lock evidence before the host attaches the original receipt.

use crate::activity::MysqlActivityPoint;

pub const SOURCE: &str = "mysql-blocking";
/// Whoever is in front of a request, and for a table also whoever is in front of those who wait there.
pub(crate) const MAX_NATIVE_DEPTH: u32 = 2;

#[derive(Clone, Copy)]
pub enum BlockingDetail {
    Blocking,
    MetadataLocks,
}

impl BlockingDetail {
    pub fn source(self) -> &'static str {
        match self {
            Self::Blocking => SOURCE,
            Self::MetadataLocks => crate::source_question::MYSQL_METADATA_LOCK_CONTEXT_SOURCE,
        }
    }
}

pub type BlockingCapture = culprit_protocol::activity::NativeBlockingRead<MysqlActivityPoint, BlockingDetail>;

#[cfg(test)]
mod tests {
    use culprit_model::profile::{ClassifiedLockKind as Kind, LockScope as Scope};
    use culprit_protocol::blocking::BlockingClassifier;

    #[test]
    fn a_lock_mode_names_its_strength_and_what_it_covers() {
        let classify = |mode: &str, resource| {
            culprit_mysql_portable::PROFILE.classify_lock(None, Some(mode), Some(resource)).unwrap()
        };
        type Strength = fn(Scope) -> Kind;
        let strengths: [(&str, Strength); 5] = [
            ("X", Kind::Exclusive),
            ("S", Kind::Shared),
            ("IX", Kind::IntentExclusive),
            ("IS", Kind::IntentShared),
            ("U", Kind::Update),
        ];
        for (mode, strength) in strengths {
            for (modifier, record, table) in [
                ("", Scope::None, Scope::Table),
                (",INSERT_INTENTION", Scope::InsertIntention, Scope::InsertIntention),
                (",GAP", Scope::Gap, Scope::Gap),
                (",REC_NOT_GAP", Scope::Row, Scope::Row),
            ] {
                let mode = format!("{mode}{modifier}");
                assert_eq!(classify(&mode, "RECORD"), strength(record), "{mode} RECORD");
                assert_eq!(classify(&mode, "TABLE"), strength(table), "{mode} TABLE");
            }
        }
        assert_eq!(classify("X,GAP,INSERT_INTENTION", "RECORD"), Kind::Exclusive(Scope::InsertIntention));
        assert_eq!(classify("SHARED_READ", "TABLE"), Kind::NamedMode("SHARED_READ".into()));
    }
}
