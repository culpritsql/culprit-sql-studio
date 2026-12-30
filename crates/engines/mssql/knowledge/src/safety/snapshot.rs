//! Native telemetry statements, including the read variants chosen by capability discovery.
use crate::resources::reads::sql;

/// A read that starts once the load of its server or of its database allows it.
pub(crate) fn under_load(mut object: Vec<String>) -> Vec<String> {
    object.extend([sql::DATABASE.latest(), crate::resources::instance::pressure::instance_pressure_sql()]);
    object
}

/// A read under a check of its load that ends with the clock.
pub(crate) fn admitted(mut object: Vec<String>) -> Vec<String> {
    object.push(crate::session::CLOCK.to_owned());
    under_load(object)
}
