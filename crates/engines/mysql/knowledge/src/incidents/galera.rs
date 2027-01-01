//! A Galera node that lost its cluster.
use super::MysqlIncidentFamily;
use crate::{
    diagnostic_incident::MysqlDiagnosticIncident,
    galera::{MARIADB_GALERA_SOURCE, MariadbGaleraPoint},
};
use culprit_check_kit::{
    declared_incident::{CaseKind, CaseWords, DeclaredCase, IncidentCase},
    incident_limit::{Extent, IncidentLimit},
};
use culprit_model::message;
use culprit_protocol::{
    NativeRecordIdentity,
    diagnostic_revision::{AfterRestart, IncidentRecovery, TroubleOf},
    recipes::Asks,
};

const NO_QUERIES: IncidentLimit = IncidentLimit::Once("the node answers no more queries");
// The server is started again, but the other nodes are as they were.
const RESTARTED: AfterRestart = AfterRestart::GoesOn;

/// The nodes that it still reaches are too few to go on.
pub struct NonPrimary;

impl DeclaredCase for NonPrimary {
    const KIND: CaseKind<Self> = CaseKind {
        of: TroubleOf::Server,
        opened_by: &[crate::questions::GALERA],
        asks: Asks::OwnReport,
        limit: NO_QUERIES,
        responsible: crate::who::CLUSTER,
        names: &[],
        over: IncidentRecovery::CompleteScope(RESTARTED),
        shown_by: |_| Some(Extent::default()),
        words: CaseWords {
            title: |_| message!("incident.native.galera.non_primary"),
            next_step: |_| message!("incident.native.galera.next"),
            verify: |_| message!("incident.native.galera.verify"),
        },
    };
}

/// It reaches no other node.
pub struct Disconnected;

impl DeclaredCase for Disconnected {
    const KIND: CaseKind<Self> = CaseKind {
        of: TroubleOf::Server,
        opened_by: &[crate::questions::GALERA],
        asks: Asks::OwnReport,
        limit: NO_QUERIES,
        responsible: crate::who::CLUSTER,
        names: &[],
        over: IncidentRecovery::CompleteScope(RESTARTED),
        shown_by: |_| Some(Extent::default()),
        words: CaseWords {
            title: |_| message!("incident.native.galera.disconnected"),
            next_step: |_| message!("incident.native.galera.next"),
            verify: |_| message!("incident.native.galera.verify"),
        },
    };
}

macro_rules! happens_to_the_node {
    ($($case:ty),+) => {$(
        impl IncidentCase for $case {
            type Incident = MysqlDiagnosticIncident;

            fn family(&self) -> MysqlIncidentFamily {
                MysqlIncidentFamily::Galera
            }

            fn accepts_identity(&self, identity: &NativeRecordIdentity) -> bool {
                identity.is_operational_from(MARIADB_GALERA_SOURCE)
            }

            /// It doesn't say enough to name its row.
            fn can_open_from(&self, identity: &NativeRecordIdentity) -> bool {
                self.accepts_identity(identity)
            }

            fn happens_to(&self) -> Option<Vec<&str>> {
                None
            }
        }
    )+};
}
happens_to_the_node!(NonPrimary, Disconnected);

pub fn failure(point: &MariadbGaleraPoint) -> Option<MysqlDiagnosticIncident> {
    let status = point.component_status.as_deref()?;
    if status.eq_ignore_ascii_case("non-primary") {
        Some(MysqlDiagnosticIncident::GaleraNonPrimary)
    } else if status.eq_ignore_ascii_case("disconnected") && point.connected == Some(false) {
        Some(MysqlDiagnosticIncident::GaleraDisconnected)
    } else {
        None
    }
}

pub fn recovered(point: &MariadbGaleraPoint) -> bool {
    point.ready == Some(true)
        && point.connected == Some(true)
        && point.component_status.as_deref().is_some_and(|state| state.eq_ignore_ascii_case("Primary"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::saved_cluster::tests::node;

    #[test]
    fn a_node_is_cut_off_only_if_both_signs_say_so_and_works_only_with_all_three() {
        let point = |ready, connected, status: &str| MariadbGaleraPoint {
            ready: Some(ready),
            connected: Some(connected),
            component_status: Some(status.into()),
            ..node("12:00", 0, true)
        };
        assert_eq!(failure(&point(false, false, "Disconnected")), Some(MysqlDiagnosticIncident::GaleraDisconnected));
        assert_eq!(failure(&point(false, true, "Disconnected")), None);
        assert_eq!(failure(&point(false, false, "Primary")), None);
        assert_eq!(failure(&point(false, true, "non-Primary")), Some(MysqlDiagnosticIncident::GaleraNonPrimary));
        assert!(recovered(&point(true, true, "Primary")));
        for (ready, connected, status) in [(false, true, "Primary"), (true, false, "Primary"), (true, true, "Joining")]
        {
            assert!(!recovered(&point(ready, connected, status)), "{ready} {connected} {status}");
        }
    }
}
