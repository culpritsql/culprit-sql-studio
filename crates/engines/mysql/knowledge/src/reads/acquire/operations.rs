use crate::reads::session::Value;
use crate::scan::{REDO_WAIT_COUNT, ScanOperations, redo_waits};
use crate::{probe::Probe, reads::Flavor, reads::session::query_with, reads::sources, reads::variables as vars};
use culprit_model::Coverage;

pub async fn collect(conn: &mut impl crate::reads::session::QueryRead, probe: &Probe) -> (ScanOperations, Coverage) {
    let mut coverage = Coverage::default();
    let mut result = ScanOperations::default();
    if let Some(status) = coverage.read(&sources::REDO_PRESSURE, vars::status(conn, &[REDO_WAIT_COUNT]).await) {
        result.redo_waits = status.get(REDO_WAIT_COUNT).map(|count| redo_waits(*count, probe.started_at.clone()));
    }
    let sql = crate::reads::native::catalog::AUTO_INCREMENT_QUERY;
    if let Some(rows) = coverage
        .read_rows(&sources::SEQUENCE_CAPACITY, query_with(conn, sql, vec![Value::from(probe.database.clone())]).await)
    {
        for r in rows {
            let column_type = r.string("column_type");
            if crate::auto_increment::integer_bounds(&column_type).is_none() {
                coverage.partial(
                    &sources::SEQUENCE_CAPACITY,
                    culprit_model::message!("provider.mysql.operations.unsupported_auto_increment"),
                );
                continue;
            };
            let (Some(current), Some(increment)) = (r.text("next_value"), r.text("step")) else { continue };
            if let Some(seq) = crate::auto_increment::capacity(
                r.string("name"),
                r.text("table_name"),
                &column_type,
                current,
                increment,
            ) {
                result.allocators.push(seq);
            }
        }
    }
    if probe.flavor == Flavor::Mariadb {
        let configuration = coverage.read(&sources::CLUSTER_HEALTH, vars::variables(conn, &["wsrep_on"]).await);
        let enabled = configuration.as_ref().is_some_and(|v| {
            v.iter().any(|(n, v)| n == "wsrep_on" && matches!(v.to_ascii_uppercase().as_str(), "ON" | "1"))
        });
        if configuration.is_some() && !enabled {
            // Replace the successful configuration probe: there is no Galera cluster to assess.
            coverage.not_applicable(
                &sources::CLUSTER_HEALTH,
                culprit_model::message!("provider.mysql.operations.galera_off"),
            );
        }
        if enabled
            && let Some(cluster) =
                coverage.read(&sources::CLUSTER_HEALTH, crate::reads::native::galera::scan(conn).await)
        {
            result.cluster = Some(cluster);
        }
    } else {
        coverage.not_applicable(
            &sources::CLUSTER_HEALTH,
            culprit_model::message!("provider.mysql.operations.galera_mariadb_only"),
        );
    }
    (result, coverage)
}

#[cfg(test)]
fn integer_bounds(column_type: &str) -> Option<(&'static str, &'static str)> {
    crate::auto_increment::integer_bounds(column_type)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounds_preserve_unsigned_bigint_precision() {
        assert_eq!(integer_bounds("bigint(20) unsigned"), Some(("0", "18446744073709551615")));
        assert_eq!(integer_bounds("decimal(20,0)"), None);
        assert_eq!(integer_bounds("int(11)"), Some(("-2147483648", "2147483647")));
    }
}
