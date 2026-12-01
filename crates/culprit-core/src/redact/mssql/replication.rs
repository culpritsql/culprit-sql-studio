//! SQL Server replication observation redaction (`AvailabilityGroup`, `GeoLink`, Hyperscale and Azure replica state).

use super::super::opaque;
use crate::Result;
use crate::facts::MssqlFact;
use crate::telemetry::{AvailabilityReplicaSample, CollectionStop};

pub(crate) fn is_withheld_fact(fact: &MssqlFact) -> bool {
    matches!(fact, MssqlFact::HyperscaleReplica(_) | MssqlFact::AzureReplicaState(_))
}

pub(crate) fn redact_fact(fact: &mut MssqlFact) -> Result<()> {
    match fact {
        MssqlFact::AvailabilityGroup(sample) => {
            availability(sample);
            Ok(())
        }
        MssqlFact::GeoLink(sample) => {
            pseudonymize(&mut sample.partner_server);
            pseudonymize(&mut sample.partner_database);
            Ok(())
        }
        _ => Err(CollectionStop::InvalidPage.error()),
    }
}

fn availability(sample: &mut AvailabilityReplicaSample) {
    // Native GUIDs are already opaque identifiers with a validated representation. Keep their equality/key.
    for name in [&mut sample.database_name, &mut sample.native_name] {
        pseudonymize(name);
    }
    if let Some(group) = &mut sample.group {
        pseudonymize(&mut group.name);
        pseudonymize(&mut group.primary_replica);
    }
    if let Some(replica) = &mut sample.replica {
        for url in [&mut replica.endpoint_url, &mut replica.read_only_routing_url, &mut replica.read_write_routing_url]
        {
            pseudonymize(url);
        }
    }
}

fn pseudonymize(value: &mut Option<String>) {
    if let Some(value) = value {
        *value = opaque(value);
    }
}
