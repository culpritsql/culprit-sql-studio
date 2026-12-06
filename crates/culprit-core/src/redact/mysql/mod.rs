//! MySQL and MariaDB snapshot observation withdrawal and sharing redaction.

use super::{FactShareDisposition, redact_native_identity, redact_resource_identity};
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
            evidence.redact_for_sharing();
            if let Some(resource) = &mut evidence.resource {
                redact_resource_identity(resource, lookup);
            }
            FactShareDisposition::Keep
        }
        MysqlFact::SessionMemorySnapshot(evidence) => {
            redact_resource_identity(&mut evidence.resource, lookup);
            for row in &mut evidence.observations {
                redact_native_identity(&mut row.identity, lookup);
            }
            FactShareDisposition::Keep
        }
        _ => FactShareDisposition::Keep,
    }
}
