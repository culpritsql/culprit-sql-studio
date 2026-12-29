//! What can open an incident on every engine. Each kind is a
//! [`SharedIncident`](culprit_check_kit::shared_incident::SharedIncident) beside its rule.

#[cfg(test)]
mod tests {
    use crate::{blocking::incidents, deadlocks, work_share::incident::HourIncident};
    use culprit_check_kit::{
        incident_limit::{LoggedFailure, RepeatedFailure},
        shared_incident::{NameInHistory, SharedIncident},
        test_support::says_what_it_must,
    };
    use culprit_model::{i18n::MessageValue, message};
    use culprit_protocol::{ActivityCondition, recipes::SharedTrigger};

    /// An hour of a statement is in the list by itself. What a poll, a log or a graph shows has a type of its own.
    fn every_kind() -> Vec<SharedIncident> {
        let conditions = [ActivityCondition::Blocked, ActivityCondition::IdleBlocker, ActivityCondition::LongRunning];
        let others = [
            incidents::LOCK_WAIT,
            incidents::CLIENT_WAIT,
            deadlocks::incident::INCIDENT,
            LoggedFailure::INCIDENT,
            RepeatedFailure::INCIDENT,
        ];
        let polled = conditions.map(|condition| *incidents::of(condition));
        HourIncident::all().map(HourIncident::declared).chain(polled).chain(others).collect()
    }

    #[test]
    fn every_kind_has_its_limit_its_name_and_somebody_responsible() {
        let kinds = every_kind();
        for trigger in SharedTrigger::ALL {
            assert!(kinds.iter().any(|kind| kind.trigger == *trigger), "nothing declares {trigger:?}");
        }
        let other = message!("view.incident_history.condition", kind = MessageValue::keyword("other")).render();
        for kind in kinds {
            says_what_it_must(kind.trigger.name(), kind.limit, &kind.responsible);
            if let NameInHistory::Kind(name) = kind.name {
                assert_ne!(kind.title().render(), other, "the catalog has no name for {name}");
            }
        }
    }
}
