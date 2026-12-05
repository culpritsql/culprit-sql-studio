//! Bind the owner's original-source registration to its host projection.
use super::OperationalRegistration;
use crate::facts::clickhouse::retained::Projection;
use culprit_clickhouse_knowledge::health::original::owns_operational_meaning;

pub(super) const MEANING: OperationalRegistration =
    OperationalRegistration { claims: owns_operational_meaning, projection: &Projection };
