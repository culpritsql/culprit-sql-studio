//! Held native participants and lock evidence before the host attaches the original receipt.

use crate::activity::MysqlActivityPoint;
use culprit_model::identity::{BlockingRequestState, FocusedRequestBinding, FocusedRequestMembership};
use culprit_protocol::activity::{ActivityFrame, BlockingClosureDescription};

pub const SOURCE: &str = "mysql-blocking";
pub(crate) const MAX_NATIVE_DEPTH: u32 = 1;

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

pub struct BlockingCapture {
    pub detail: BlockingDetail,
    pub activity: ActivityFrame<MysqlActivityPoint>,
    pub binding: FocusedRequestBinding,
    pub membership: FocusedRequestMembership,
    pub request_end: BlockingRequestState,
    pub closure: BlockingClosureDescription,
}

#[cfg(test)]
mod tests {
    use culprit_protocol::activity::LockWait;
    use culprit_protocol::blocking::{lock_kind_in, lock_phrase_in};

    #[test]
    fn mysql_lock_names_read_as_words() {
        let profile = &culprit_mysql_portable::PROFILE;
        let mysql: LockWait<()> = LockWait {
            session: "9".into(),
            mode: Some("X,REC_NOT_GAP".into()),
            resource: Some("RECORD".into()),
            object: Some("shop.orders".into()),
            index: Some("PRIMARY".into()),
            native: None,
        };
        assert_eq!(lock_phrase_in(profile, None, Some(&mysql)).unwrap(), "an exclusive row lock on shop.orders");
        let gap = LockWait { mode: Some("X,GAP,INSERT_INTENTION".into()), ..mysql.clone() };
        assert_eq!(lock_kind_in(profile, None, Some(&gap)).unwrap(), "an exclusive insert-intention lock");

        let mut out = Vec::new();
        for mode in ["X", "S", "IX", "IS", "U"] {
            for scope in ["", ",INSERT_INTENTION", ",GAP", ",REC_NOT_GAP"] {
                for resource in ["RECORD", "TABLE"] {
                    let l: LockWait<()> = LockWait {
                        session: "1".into(),
                        mode: Some(format!("{mode}{scope}")),
                        resource: Some(resource.into()),
                        object: None,
                        index: None,
                        native: None,
                    };
                    out.push(format!("{mode}{scope} {resource}: {}", lock_kind_in(profile, None, Some(&l)).unwrap()));
                }
            }
        }
        assert_eq!(
            out.join("\n"),
            r#"X RECORD: an exclusive lock
X TABLE: an exclusive table lock
X,INSERT_INTENTION RECORD: an exclusive insert-intention lock
X,INSERT_INTENTION TABLE: an exclusive insert-intention lock
X,GAP RECORD: an exclusive gap lock
X,GAP TABLE: an exclusive gap lock
X,REC_NOT_GAP RECORD: an exclusive row lock
X,REC_NOT_GAP TABLE: an exclusive row lock
S RECORD: a shared lock
S TABLE: a shared table lock
S,INSERT_INTENTION RECORD: a shared insert-intention lock
S,INSERT_INTENTION TABLE: a shared insert-intention lock
S,GAP RECORD: a shared gap lock
S,GAP TABLE: a shared gap lock
S,REC_NOT_GAP RECORD: a shared row lock
S,REC_NOT_GAP TABLE: a shared row lock
IX RECORD: an intent-exclusive lock
IX TABLE: an intent-exclusive table lock
IX,INSERT_INTENTION RECORD: an intent-exclusive insert-intention lock
IX,INSERT_INTENTION TABLE: an intent-exclusive insert-intention lock
IX,GAP RECORD: an intent-exclusive gap lock
IX,GAP TABLE: an intent-exclusive gap lock
IX,REC_NOT_GAP RECORD: an intent-exclusive row lock
IX,REC_NOT_GAP TABLE: an intent-exclusive row lock
IS RECORD: an intent-shared lock
IS TABLE: an intent-shared table lock
IS,INSERT_INTENTION RECORD: an intent-shared insert-intention lock
IS,INSERT_INTENTION TABLE: an intent-shared insert-intention lock
IS,GAP RECORD: an intent-shared gap lock
IS,GAP TABLE: an intent-shared gap lock
IS,REC_NOT_GAP RECORD: an intent-shared row lock
IS,REC_NOT_GAP TABLE: an intent-shared row lock
U RECORD: an update lock
U TABLE: an update table lock
U,INSERT_INTENTION RECORD: an update insert-intention lock
U,INSERT_INTENTION TABLE: an update insert-intention lock
U,GAP RECORD: an update gap lock
U,GAP TABLE: an update gap lock
U,REC_NOT_GAP RECORD: an update row lock
U,REC_NOT_GAP TABLE: an update row lock"#
        );
    }
}
