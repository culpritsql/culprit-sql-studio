//! MySQL and MariaDB snapshot observation withdrawal and sharing redaction.

use super::FactShareDisposition;
use crate::facts::MysqlFact;
use crate::telemetry::{MYSQL_SCHEDULED_EVENTS_SOURCE, RecordedOperationalRead};

pub(crate) fn withdraw_for_sharing(fact: &mut MysqlFact) -> FactShareDisposition {
    match fact {
        MysqlFact::GroupReplication(recorded) => {
            *recorded = RecordedOperationalRead::Unavailable {
                reason: crate::message!("view.group_replication.sharing_withheld"),
            };
        }
        MysqlFact::Galera(recorded) => {
            *recorded =
                RecordedOperationalRead::Unavailable { reason: crate::message!("view.galera.sharing_withheld") };
        }
        _ => {}
    }
    FactShareDisposition::Keep
}

pub(crate) fn redact_for_sharing(
    fact: &mut MysqlFact,
    lookup: &culprit_model::StampLookup<'_>,
) -> FactShareDisposition {
    match fact {
        MysqlFact::ScheduledEvents { snapshot, read_complete } => {
            let message = if snapshot.is_valid_read(*read_complete) {
                crate::message!("view.mysql_events.sharing_withheld")
            } else {
                crate::message!("view.jobs.invalid")
            };
            FactShareDisposition::DropAndRecordUnavailable { order: 2, source: MYSQL_SCHEDULED_EVENTS_SOURCE, message }
        }
        MysqlFact::ErrorLog(evidence) => {
            culprit_mysql_knowledge::redact::redact_error_log(evidence, lookup);
            FactShareDisposition::Keep
        }
        MysqlFact::SessionMemorySnapshot(evidence) => {
            culprit_mysql_knowledge::redact::redact_session_memory(evidence, lookup);
            FactShareDisposition::Keep
        }
        _ => FactShareDisposition::Keep,
    }
}
