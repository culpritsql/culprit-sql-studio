//! The transport schedules samples on the same clock as its query budget.
use culprit_model::{Result, waits::WaitSample};
use culprit_pgwire_host::Connector;
use culprit_yugabyte_knowledge::reads::waits::WaitWindow;

pub(crate) async fn sample(connector: &Connector, requested: u32) -> Result<WaitSample> {
    let window = WaitWindow::new(requested)?;
    let mut session = crate::read::application(connector.clone(), window.duration());
    let result = window
        .observe(
            &mut session,
            || tokio::time::Instant::now().into_std(),
            |deadline| tokio::time::sleep_until(deadline.into()),
        )
        .await;
    session.finish(result).await
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn sample_refuses_zero_and_above_ceiling_seconds_without_clamping() {
        let owner = crate::fixture_owner();
        let spec = culprit_protocol::connection::ConnectionSpec {
            engine: Some(owner.id()),
            host: "127.0.0.1".into(),
            port: Some(1),
            database: Some("app".into()),
            ..Default::default()
        };
        let connector = crate::wire::connector(&spec, owner).unwrap();
        for invalid_seconds in [0, 61, u32::MAX] {
            let err = sample(&connector, invalid_seconds)
                .await
                .expect_err("out-of-range sample duration must be refused without clamping");
            assert_eq!(err.code, culprit_model::ErrorCode::InvalidInput, "seconds={invalid_seconds}");
        }
    }
}
