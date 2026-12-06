//! The full definition and app issue projection share the native constraint relation and flags.
#[cfg(test)]
use crate::value::Rec;
#[cfg(test)]
use culprit_model::Result;
#[cfg(test)]
use culprit_mssql_knowledge::catalog::check_constraints::MssqlCheckConstraint;
pub(crate) use culprit_mssql_knowledge::catalog::sql::check_constraint_relation_issues as issues_sql;

pub(crate) use culprit_mssql_knowledge::catalog::sql::check_constraints as select_sql;

#[cfg(test)]
pub(crate) fn decode(row: &Rec, limit: usize) -> Result<MssqlCheckConstraint> {
    MssqlCheckConstraint::decode(row, limit, crate::conn::standalone_owner().grammar())
}

#[cfg(any(test, all(feature = "native-test-support", debug_assertions)))]
pub(crate) mod fixture;
#[cfg(test)]
pub(crate) mod tests;
