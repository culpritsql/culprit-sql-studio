use super::*;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct ReplicationMemberReading {
    pub reference: DiagnosticEvidenceRef,
    pub observed_from: String,
    pub observed_until: String,
    pub member: ReplicationMemberIdentity,
    pub counters: ReplicationMemberCounters,
}

impl ReplicationMemberReading {
    pub(super) fn is_valid(&self) -> bool {
        self.reference.is_valid()
            && self.member.valid_for(&self.reference.native_key)
            && self.counters.valid_for(&self.member)
            && ObservationBounds::new(&self.observed_from, &self.observed_until).is_some()
    }
    pub(super) fn from_row(source: &CollectionDescription, row: &DiagnosticOriginalRow<'_>) -> Option<Self> {
        let TelemetryRecord::Operational(observation) = row.record else { return None };
        let (from, until, member, counters) = super::super::mysql::member_reading_from_row(source, observation)?;
        let reading =
            Self { reference: row.reference.clone(), observed_from: from, observed_until: until, member, counters };
        reading.is_valid().then_some(reading)
    }

    pub(in crate::telemetry) fn in_capture(
        source: &CollectionDescription,
        rows: &[DiagnosticOriginalRow<'_>],
    ) -> Option<Self> {
        let mut matching = rows.iter().filter_map(|row| Self::from_row(source, row));
        let reading = matching.next()?;
        matching.next().is_none().then_some(reading)
    }
}
