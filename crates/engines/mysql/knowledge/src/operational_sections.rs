//! Ordered contribution of owner-specific sections to a prepared report.

use culprit_check_kit::preparation::PreparationStep;

/// The host adapts the retained evidence and publishes concrete report fields.
pub trait OperationalSections {
    fn session_memory(&mut self);
    fn group_replication(&mut self);
    fn galera(&mut self);
}
pub fn steps<Host: OperationalSections>() -> [PreparationStep<fn(&mut Host)>; 3] {
    [
        PreparationStep::new(4, Host::session_memory),
        PreparationStep::new(41, Host::group_replication),
        PreparationStep::new(42, Host::galera),
    ]
}
