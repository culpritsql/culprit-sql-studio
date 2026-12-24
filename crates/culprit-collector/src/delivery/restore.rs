//! Lists the diagnoses and their waiting inputs that a queue takes back from its archive.
use super::recovery::RecoveryStore;
use culprit_evidence::delivery::heads::DiagnosticHeadPage;
use culprit_evidence::delivery::recovery::RecoveryPage;
use culprit_model::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_protocol::RangeDomain;

/// The full working set has to be restored before source activation, successful empty checkpoints as well.
pub async fn diagnostic_heads_page<D: RangeDomain + PartialEq, S: RecoveryStore<D> + ?Sized>(
    queue: Option<&str>,
    store: &S,
    cursor: Option<&str>,
    limit: u32,
) -> Result<DiagnosticHeadPage> {
    same_archive(queue, store.id())?;
    let page = store.diagnostic_heads(cursor, limit).await?;
    within(limit, page.heads.len())?;
    Ok(page)
}
/// Published native inputs remain here until their first diagnostic checkpoint is durably committed.
/// The supplied logical label never authorizes or opens a source connection.
pub async fn diagnostic_inputs_page<D: RangeDomain + PartialEq, S: RecoveryStore<D> + ?Sized>(
    queue: Option<&str>,
    store: &S,
    cursor: Option<&str>,
    limit: u32,
) -> Result<RecoveryPage<D>> {
    same_archive(queue, store.id())?;
    let page = store.pending_diagnostic_inputs(cursor, limit).await?;
    within(limit, page.ranges.len())?;
    Ok(page)
}
fn same_archive(queue: Option<&str>, store: &str) -> Result<()> {
    if queue != Some(store) {
        return Err(locate_error!(DeliveryProblem::DestinationChanged.error()));
    }
    Ok(())
}
fn within(limit: u32, rows: usize) -> Result<()> {
    if rows > limit as usize {
        return Err(locate_error!(DeliveryProblem::Capacity.error()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::scripted::{ScriptedStore, captures};
    use super::*;
    use culprit_evidence::delivery::recovery::RecoveryRead as _;

    fn problem<T>(result: Result<T>) -> Option<DeliveryProblem> {
        result.err().map(|error| match error.detail {
            Some(culprit_model::ErrorDetail::Delivery(problem)) => problem,
            other => panic!("{other:?}"),
        })
    }

    #[tokio::test]
    async fn a_queue_lists_only_its_own_archive_and_no_page_is_longer_than_asked() {
        let mut store = ScriptedStore::new();
        store.diagnostic_inputs = captures(1..=3);
        let id = store.id().to_owned();
        for queue in [None, Some("another")] {
            let foreign = Some(DeliveryProblem::DestinationChanged);
            assert_eq!(problem(diagnostic_heads_page(queue, &store, None, 3).await), foreign);
            assert_eq!(problem(diagnostic_inputs_page(queue, &store, None, 3).await), foreign);
        }
        assert!(diagnostic_heads_page(Some(&id), &store, None, 3).await.unwrap().heads.is_empty());
        assert_eq!(diagnostic_inputs_page(Some(&id), &store, None, 3).await.unwrap().ranges, store.diagnostic_inputs);
        let longer = Some(DeliveryProblem::Capacity);
        assert_eq!(problem(diagnostic_inputs_page(Some(&id), &store, None, 2).await), longer);
        assert_eq!(problem(within(2, 3)), longer);
        assert_eq!(problem(within(3, 3)), None);
    }
}
