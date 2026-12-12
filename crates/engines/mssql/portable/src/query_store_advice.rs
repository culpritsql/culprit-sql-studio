//! Query Store commands use validated native identifiers and never infer a replica scope.

use culprit_model::{AdviceIdentifierQuote::UnquotedDigits, AdviceSql, SensitiveKind};

use crate::advice_fragments as sql;

pub enum Command<'a> {
    Force(&'a str),
    Unforce(&'a str),
    ClearHints,
}

pub fn canonical_id(id: &str) -> bool {
    id.parse::<u64>().is_ok_and(|value| value.to_string() == id)
}

impl Command<'_> {
    pub fn advice(self, query_id: &str, group: Option<&str>) -> Option<AdviceSql> {
        let (procedure, plan) = match self {
            Self::Force(plan) => (sql::FORCE_PLAN, Some(plan)),
            Self::Unforce(plan) => (sql::UNFORCE_PLAN, Some(plan)),
            Self::ClearHints => (sql::CLEAR_HINTS, None),
        };
        if !canonical_id(query_id) || !plan.is_none_or(canonical_id) || !group.is_none_or(canonical_id) {
            return None;
        }
        let mut statement = AdviceSql::builder();
        statement.fragment(procedure).sensitive(SensitiveKind::QueryId, query_id, UnquotedDigits);
        if let Some(plan) = plan {
            statement.fragment(sql::PLAN_ID).sensitive(SensitiveKind::NativeIdentity, plan, UnquotedDigits);
        }
        if let Some(group) = group {
            statement.fragment(sql::REPLICA_GROUP_ID).sensitive(
                SensitiveKind::AvailabilityGroup,
                group,
                UnquotedDigits,
            );
        }
        statement.fragment(sql::SEMICOLON);
        Some(statement.build())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PROFILE;
    use culprit_model::AdviceDisclosure;

    #[test]
    fn query_store_ids_are_canonical_and_redacted_independently() {
        for invalid in ["", "+7", "08", "0; SELECT", "18446744073709551616"] {
            assert!(Command::Force(invalid).advice("123", None).is_none());
            assert!(Command::ClearHints.advice("123", Some(invalid)).is_none());
            assert!(Command::Unforce("456").advice(invalid, None).is_none());
        }
        let advice = Command::Force("456").advice("123", Some("789")).unwrap();
        let render = |disclosure| advice.render(disclosure, PROFILE.dialect(), PROFILE.grammar()).unwrap();
        assert_eq!(
            render(AdviceDisclosure::Granted),
            "EXEC sp_query_store_force_plan @query_id = 123, @plan_id = 456, @replica_group_id = 789;"
        );
        assert_eq!(
            render(AdviceDisclosure::Redacted),
            "EXEC sp_query_store_force_plan @query_id = [query-id], @plan_id = [native-identity], @replica_group_id = [availability-group];"
        );
    }
}
