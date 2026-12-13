//! A retained WAL loss needs the actual slot name, native verdict and observation time.
use culprit_model::{
    MeasurementScope, NativeIdentity, ObservationBounds, i18n::Message, ids::valid_evidence_key as valid_key, message,
    replication::NativeReplicationSample,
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

pub struct SlotLoss<'a> {
    pub slot: &'a str,
    pub reason: Option<&'a str>,
}

impl<'a> SlotLoss<'a> {
    pub fn from_record(source: &str, sample: &'a NativeReplicationSample, bounds: &ObservationBounds) -> Option<Self> {
        let data = &sample.measurements;
        let property = |name| data.properties.get(name).map(String::as_str);
        let slot = recorded_name(
            source,
            &data.identity,
            sample.slot_name.as_deref(),
            property("kind"),
            property("slot_name"),
        )?;
        let loss = Self { slot, reason: property("invalidation_reason") };
        (sample.is_valid()
            && data.scope == MeasurementScope::Server
            && property("name") == Some(slot)
            && property("wal_status") == Some("lost")
            && bounds.contains(property("observed_at")?)
            && loss.is_valid())
        .then_some(loss)
    }

    pub fn is_valid(&self) -> bool {
        valid_key(self.slot) && self.reason.is_none_or(valid_key)
    }

    pub fn title(&self) -> Message {
        match self.reason {
            Some(reason) => message!("incident.native.slot.reason", slot = self.slot, reason = reason),
            None => message!("incident.native.slot.lost", slot = self.slot),
        }
    }

    pub fn guidance() -> Message {
        message!("incident.native.slot.next")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
        assert!(SlotLoss::from_record(source, &sample, &bounds).is_none());
        sample.slot_name = Some("ledger".into());
        let loss = SlotLoss::from_record(source, &sample, &bounds).unwrap();
        assert_eq!((loss.slot, loss.reason), ("ledger", Some("wal_removed")));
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
            assert!(SlotLoss::from_record(source, &changed, &bounds).is_none());
        }
    }
}
