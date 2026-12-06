//! SQL Server replication observation redaction (`AvailabilityGroup`, `GeoLink`, Hyperscale and Azure replica state).

use crate::Result;
use crate::facts::MssqlFact;
use crate::telemetry::{AvailabilityReplicaSample, CollectionStop};
use culprit_model::{SensitiveKind, StampLookup};

pub(crate) fn is_withheld_fact(fact: &MssqlFact) -> bool {
    matches!(fact, MssqlFact::HyperscaleReplica(_) | MssqlFact::AzureReplicaState(_))
}

pub(crate) fn redact_fact(fact: &mut MssqlFact, lookup: &StampLookup<'_>) -> Result<()> {
    match fact {
        MssqlFact::AvailabilityGroup(sample) => {
            availability(sample, lookup);
            Ok(())
        }
        MssqlFact::GeoLink(sample) => {
            pseudonymize(&mut sample.partner_server, SensitiveKind::HostEndpoint, lookup);
            pseudonymize(&mut sample.partner_database, SensitiveKind::DatabaseName, lookup);
            Ok(())
        }
        _ => Err(CollectionStop::InvalidPage.error()),
    }
}

fn availability(sample: &mut AvailabilityReplicaSample, lookup: &StampLookup<'_>) {
    // Native GUIDs are already opaque identifiers with a validated representation. Keep their equality/key.
    pseudonymize(&mut sample.database_name, SensitiveKind::DatabaseName, lookup);
    pseudonymize(&mut sample.native_name, SensitiveKind::Replica, lookup);
    if let Some(group) = &mut sample.group {
        pseudonymize(&mut group.name, SensitiveKind::AvailabilityGroup, lookup);
        pseudonymize(&mut group.primary_replica, SensitiveKind::Replica, lookup);
    }
    if let Some(replica) = &mut sample.replica {
        for url in [&mut replica.endpoint_url, &mut replica.read_only_routing_url, &mut replica.read_write_routing_url]
        {
            pseudonymize(url, SensitiveKind::EndpointUrl, lookup);
        }
    }
}

fn pseudonymize(value: &mut Option<String>, kind: SensitiveKind, lookup: &StampLookup<'_>) {
    if let Some(value) = value {
        *value = lookup.mask(kind, value);
    }
}
