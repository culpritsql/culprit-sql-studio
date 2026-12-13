pub(crate) use culprit_mssql_knowledge::statement_origin::*;

#[cfg(test)]
use crate::value::Rec;
#[cfg(test)]
use culprit_model::workload::StatementOrigin;

#[cfg(test)]
pub(crate) fn read(row: &Rec, text: Option<&str>) -> Provenance {
    read_in(row, text, crate::conn::standalone_owner().grammar())
}

#[cfg(test)]
fn read_prefix(row: &Rec, text: Option<&str>, complete: bool) -> Provenance {
    read_prefix_in(row, text, complete, crate::conn::standalone_owner().grammar())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::value::Val;
    #[test]
    fn generated_batches_round_trip_monitoring_and_requested_command_ownership_separately() {
        let row = Rec::of(&[("engine_internal", Val::Int(0)), ("cloud_internal", Val::Int(0))]);
        for sql in [
            "SELECT N'/* culprit */' AS label",
            "WITH x AS(SELECT 1 AS n) SELECT n FROM x",
            "SET LOCK_TIMEOUT 2000",
            "DBCC SHOW_STATISTICS(N't',N'i') WITH HISTOGRAM",
        ] {
            let monitoring = monitoring_batch(sql);
            let classified = read(&row, Some(&monitoring));
            assert_eq!(classified.origin, StatementOrigin::CulpritMonitoring);
            assert_eq!(classified.template_id, Some(template_id(sql)));
            let requested = requested_batch(sql);
            let classified = read(&row, Some(&requested));
            assert_eq!(classified.origin, StatementOrigin::Culprit);
            assert!(classified.template_id.is_none(), "requested commands are not collector templates");
        }
    }

    #[test]
    fn boxed_negative_cloud_fact_does_not_supply_missing_engine_ownership_or_hide_internal_queries() {
        for (engine, cloud, expected) in [
            (Val::Int(0), Val::Int(0), StatementOrigin::Application),
            (Val::Null, Val::Int(0), StatementOrigin::Unknown),
            (Val::Int(0), Val::Null, StatementOrigin::Unknown),
            (Val::Int(1), Val::Int(0), StatementOrigin::EngineInternal),
            (Val::Int(0), Val::Int(1), StatementOrigin::EngineInternal),
        ] {
            let row = Rec::of(&[("engine_internal", engine), ("cloud_internal", cloud)]);
            assert_eq!(read(&row, Some("SELECT id FROM dbo.items")).origin, expected);
        }
    }

    #[test]
    fn provenance_uses_real_comments_and_keeps_unknowns_explicit() {
        let user = Rec::of(&[("engine_internal", Val::Int(0)), ("cloud_internal", Val::Int(0))]);
        assert_eq!(
            read(&user, Some("SELECT /* culprit */ /* culprit:monitor */ 1")).origin,
            StatementOrigin::CulpritMonitoring
        );
        assert_eq!(read(&user, Some("SELECT /* culprit */ 1")).origin, StatementOrigin::Culprit);
        for sql in [
            "SELECT N'/* culprit */'",
            "SELECT [/* culprit */] FROM t",
            "SELECT 1 -- /* culprit */",
            "SELECT /* outer /* culprit */ */ 1",
        ] {
            assert_eq!(read(&user, Some(sql)).origin, StatementOrigin::Application);
        }
        assert_eq!(read(&user, None).origin, StatementOrigin::Unknown);
        assert_eq!(read(&user, Some("SELECT /* unfinished")).origin, StatementOrigin::Unknown);
        let internal = Rec::of(&[("engine_internal", Val::Int(1))]);
        assert_eq!(read(&internal, None).origin, StatementOrigin::EngineInternal);
    }
}

#[cfg(test)]
mod native_tests;
