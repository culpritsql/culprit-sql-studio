//! SQL Server replication observation redaction (`AvailabilityGroup`, `GeoLink`, Hyperscale and Azure replica state).

use crate::Result;
use crate::facts::MssqlFact;
use crate::telemetry::CollectionStop;
use culprit_model::StampLookup;

pub(crate) fn is_withheld_fact(fact: &MssqlFact) -> bool {
    matches!(fact, MssqlFact::HyperscaleReplica(_) | MssqlFact::AzureReplicaState(_))
}

pub(crate) fn redact_fact(fact: &mut MssqlFact, lookup: &StampLookup<'_>) -> Result<()> {
    match fact {
        MssqlFact::AvailabilityGroup(sample) => {
            culprit_mssql::redact::redact_availability_replica(sample, lookup);
            Ok(())
        }
        MssqlFact::GeoLink(sample) => {
            culprit_mssql::redact::redact_geo_link(sample, lookup);
            Ok(())
        }
        _ => Err(CollectionStop::InvalidPage.error()),
    }
}
