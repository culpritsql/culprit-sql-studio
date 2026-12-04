//! SQL Server native replica identity is decoded by Knowledge.
pub(crate) use culprit_mssql_knowledge::replica::{ID_EXPRESSION, id};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::value::{Rec, Val};

    #[test]
    fn native_replica_ids_preserve_unknown_and_reject_role_endpoint_and_zero_guid_substitutes() {
        for value in [Val::Null, Val::Text("91487244-730d-4b83-8e49-d482241c7288".into())] {
            let row = Rec::of(&[("replica_id", value.clone())]);
            let expected = match value {
                Val::Null => None,
                Val::Text(value) => Some(value),
                _ => unreachable!(),
            };
            assert_eq!(id(&row, "replica_id").unwrap(), expected);
        }
        for value in [
            "READ_ONLY",
            "secondary",
            "myserver.database.windows.net",
            "00000000-0000-0000-0000-000000000000",
            "91487244-730d-4b83-8e49-d482241c7288truncated",
        ] {
            assert!(id(&Rec::of(&[("replica_id", Val::Text(value.into()))]), "replica_id").is_err());
        }
    }
}
