use super::*;
use culprit_mssql_knowledge::agent_jobs::reads::fixture::{context_row, layout_rows, replies};
pub(crate) fn request() -> (CollectionSubject, CollectionBudget) {
    (
        CollectionSubject::Shared {
            resource: SharedResourceIdentity {
                engine: culprit_mssql_knowledge::ID,
                kind: SharedResourceKind::Instance,
                namespace: NativeIdentity::new("fixture-machine").qualified("kind", "sql-server-network-machine"),
                native: NativeIdentity::new("fixture-machine\\NATIVE").qualified("kind", "sql-server-instance"),
            },
        },
        bounded_budget(&CollectionBudget::upper_limits()),
    )
}
/// A server of this version that hides the columns of one kind of object, or of none.
pub(crate) fn server(major: &str, hidden: Option<MssqlAgentObject>) -> Vec<ReadResult<Vec<Rec>>> {
    let kind = hidden.map(|object| layout::OBJECTS.iter().position(|wanted| *wanted == object).unwrap() as i64);
    let context = match hidden {
        Some(MssqlAgentObject::Sessions) => {
            replace(&context_row(), &[("session_id", Val::Null), ("agent_started_without_offset", Val::Null)])
        }
        Some(MssqlAgentObject::Services) => replace(
            &context_row(),
            &[("servicename", Val::Null), ("service_status", Val::Null), ("started_with_offset", Val::Null)],
        ),
        _ => context_row(),
    };
    let mut replies = replies();
    for index in [3, 9] {
        replies[index] = Ok(layout_rows()
            .into_iter()
            .map(|row| {
                if Some(integer(&row, "kind").unwrap()) == kind {
                    replace(
                        &row,
                        &[
                            ("native_type", Val::Null),
                            ("native_length", Val::Null),
                            ("native_nullable", Val::Null),
                            ("object_id", Val::Null),
                        ],
                    )
                } else {
                    row
                }
            })
            .collect());
    }
    for index in [5, 10] {
        replies[index] = Ok(vec![context.clone()]);
    }
    for index in [0, 11] {
        replies[index] = Ok(vec![replace(&metadata(), &[("major", Val::Text(major.into()))])]);
    }
    replies
}
