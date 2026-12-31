//! A retained WAL loss needs the actual slot name, native verdict and observation time.
use crate::{diagnostic_incident::PostgresDiagnosticIncident, incident_history::PostgresIncidentFamily};
use culprit_check_kit::{
    declared_incident::{CaseKind, CaseWords, DeclaredCase, IncidentCase},
    incident_limit::{Extent, IncidentLimit},
    named_parts::Names,
};
use culprit_model::{
    MeasurementScope, NativeIdentity, ObservationBounds,
    derived_diagnosis::DerivedPartKind,
    i18n::{Message, MessageValue},
    ids::valid_evidence_key as valid_key,
    message,
    replication::NativeReplicationSample,
};
use culprit_protocol::{
    NativeRecordIdentity,
    derived_diagnosis::responsibility::{PartEvidence, PartName},
    diagnostic_revision::{AfterRestart, IncidentRecovery, TroubleOf},
    recipes::{Asks, First, Opener},
};

pub(super) fn recorded_name<'a>(
    source: &str,
    identity: &NativeIdentity,
    slot: Option<&'a str>,
    kind: Option<&str>,
    name: Option<&str>,
) -> Option<&'a str> {
    let slot = slot?;
    (source == super::slot_source()
        && identity.id == source
        && identity.qualifiers.get("native_id")? == slot
        && kind == Some("slot")
        && name == Some(slot))
    .then_some(slot)
}

#[derive(serde::Serialize, serde::Deserialize, ts_rs::TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct PostgresSlotLoss {
    pub slot: String,
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub backend_start: Option<culprit_model::UtcInstant>,
}

/// The server still has all the WAL that the consumer of this slot needs.
pub fn slot_is_usable(source: &str, sample: &NativeReplicationSample) -> bool {
    let data = &sample.measurements;
    let property = |name| data.properties.get(name).map(String::as_str);
    let slot = sample.slot_name.as_deref();
    recorded_name(source, &data.identity, slot, property("kind"), property("slot_name")).is_some()
        && sample.is_valid()
        && data.scope == MeasurementScope::Server
        && matches!(property("wal_status"), Some("reserved" | "extended" | "unreserved"))
}

impl DeclaredCase for PostgresSlotLoss {
    const KIND: CaseKind<Self> = CaseKind {
        of: TroubleOf::Server,
        opened_by: &[Opener::Read(
            "postgres.replication",
            First::Sorted("native_source<>'pg_recovery',coalesce(native_values::jsonb->>'wal_status','')<>'lost'"),
        )],
        asks: Asks::OwnReport,
        limit: IncidentLimit::Once("the replica has to be built again"),
        responsible: crate::who::LOST_SLOT,
        names: &[Names::Part {
            kind: DerivedPartKind::Setting,
            shown_by: PartEvidence::EngineReported,
            name: |loss| loss.gave_it_up().map(|setting| PartName::new(setting).on(&loss.slot)),
        }],
        over: IncidentRecovery::Listed(AfterRestart::GoesOn),
        shown_by: |loss| loss.names_its_slot().then(Extent::default),
        words: CaseWords {
            title: Self::title,
            next_step: |_| message!("incident.native.slot.next"),
            verify: |_| message!("incident.native.slot.verify"),
        },
    };
}

impl IncidentCase for PostgresSlotLoss {
    type Incident = PostgresDiagnosticIncident;

    fn family(&self) -> PostgresIncidentFamily {
        PostgresIncidentFamily::Slots
    }

    fn accepts_identity(&self, identity: &NativeRecordIdentity) -> bool {
        matches!(identity, NativeRecordIdentity::Replication { source, key }
            if source == super::slot_source() && self.identity().key().as_ref().ok() == Some(key))
    }

    /// It names its row, and no other shows it.
    fn can_open_from(&self, identity: &NativeRecordIdentity) -> bool {
        self.accepts_identity(identity)
    }

    fn happens_to(&self) -> Option<Vec<&str>> {
        Some(vec![&self.slot])
    }
}

impl PostgresSlotLoss {
    pub fn from_record(source: &str, sample: &NativeReplicationSample, bounds: &ObservationBounds) -> Option<Self> {
        let data = &sample.measurements;
        let property = |name| data.properties.get(name).map(String::as_str);
        let slot = recorded_name(
            source,
            &data.identity,
            sample.slot_name.as_deref(),
            property("kind"),
            property("slot_name"),
        )?;
        let loss = Self {
            slot: slot.to_owned(),
            reason: property("invalidation_reason").map(str::to_owned),
            backend_start: property("backend_start").map(culprit_model::UtcInstant::parse).transpose().ok()?,
        };
        (sample.is_valid()
            && data.scope == MeasurementScope::Server
            && property("name") == Some(slot)
            && property("wal_status") == Some("lost")
            && bounds.contains(property("observed_at")?)
            && loss.names_its_slot()
            && loss.identity() == data.identity)
            .then_some(loss)
    }

    fn identity(&self) -> NativeIdentity {
        let identity = NativeIdentity::new(super::slot_source()).qualified("native_id", &self.slot);
        match &self.backend_start {
            Some(start) => identity.qualified("backend_start", start.as_str()),
            None => identity,
        }
    }

    /// The setting because of which the server gave up the slot. Removed rows have none, because the primary removes them
    /// for more than one reason. https://www.postgresql.org/docs/18/view-pg-replication-slots.html
    fn gave_it_up(&self) -> Option<&'static str> {
        match self.reason.as_deref()? {
            "wal_removed" => Some("max_slot_wal_keep_size"),
            "idle_timeout" => Some("idle_replication_slot_timeout"),
            "wal_level_insufficient" => Some("wal_level"),
            _ => None,
        }
    }

    fn names_its_slot(&self) -> bool {
        valid_key(&self.slot) && self.reason.as_deref().is_none_or(valid_key)
    }

    fn title(&self) -> Message {
        match self.reason.as_deref().map(MessageValue::state_word) {
            Some(reason) => message!("incident.native.slot.reason", slot = self.slot.as_str(), reason = reason),
            None => message!("incident.native.slot.lost", slot = self.slot.as_str()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_shared_copy_shows_why_a_later_postgres_gave_up_a_slot() {
        let shown = |reason: &str| {
            let loss = PostgresSlotLoss { slot: "ledger".into(), reason: Some(reason.into()), backend_start: None };
            loss.title().shared(culprit_postgres_portable::PROFILE.grammar()).unwrap().render()
        };
        assert!(shown("wal_removed").contains("wal_removed"));
        assert!(shown("subscriber_dropped").contains("subscriber_dropped"));
        assert!(!shown("no row for 'alice'").contains("alice"));
    }

    use culprit_model::native_counters::NativeCounterSet;

    #[test]
    fn retained_loss_requires_one_named_slot_and_the_native_loss_verdict() {
        let source = super::super::slot_source();
        let bounds = ObservationBounds::new("2020-01-01T04:00:00Z", "2020-01-01T04:00:01Z").unwrap();
        let mut sample = NativeReplicationSample::new(NativeCounterSet {
            identity: NativeIdentity::new(source).qualified("native_id", "ledger"),
            scope: MeasurementScope::Server,
            counters: vec![],
            ratios: vec![],
            ratio_gaps: vec![],
            properties: [
                ("name", "ledger"),
                ("slot_name", "ledger"),
                ("kind", "slot"),
                ("wal_status", "lost"),
                ("observed_at", "2020-01-01T04:00:00Z"),
                ("invalidation_reason", "wal_removed"),
            ]
            .map(|(key, value)| (key.into(), value.into()))
            .into(),
        })
        .unwrap();
        assert!(PostgresSlotLoss::from_record(source, &sample, &bounds).is_none());
        sample.slot_name = Some("ledger".into());
        let loss = PostgresSlotLoss::from_record(source, &sample, &bounds).unwrap();
        assert_eq!((loss.slot.as_str(), loss.reason.as_deref()), ("ledger", Some("wal_removed")));
        let mut linked = sample.clone();
        let start = "2020-01-01T10:00:00Z";
        linked.measurements.properties.insert("backend_start".into(), start.into());
        assert!(PostgresSlotLoss::from_record(source, &linked, &bounds).is_none());
        linked.measurements.identity = linked.measurements.identity.qualified("backend_start", start);
        linked.key = linked.measurements.key().unwrap();
        let linked_loss = PostgresSlotLoss::from_record(source, &linked, &bounds).unwrap();
        let linked_receipt =
            culprit_protocol::NativeRecordIdentity::Replication { source: source.into(), key: linked.key };
        assert!(linked_loss.accepts_identity(&linked_receipt));
        assert!(!loss.accepts_identity(&linked_receipt));
        for (field, value) in [
            ("name", "other"),
            ("slot_name", "other"),
            ("wal_status", "unreserved"),
            ("kind", "sender"),
            ("observed_at", "2020-01-01T04:00:02Z"),
        ] {
            let mut changed = sample.clone();
            changed.measurements.properties.insert(field.into(), value.into());
            assert!(changed.is_valid());
            assert!(PostgresSlotLoss::from_record(source, &changed, &bounds).is_none());
            assert_eq!(slot_is_usable(source, &changed), field == "wal_status", "{field}");
        }
        assert!(!slot_is_usable(source, &sample));
    }
}
