//! Prove that nothing runs any more on a session whose request was stopped.
use crate::conn::MsClient;
use culprit_model::limits::STOP_CONFIRMATION_TIMEOUT;

/// Ask SQL Server to stop whatever this session runs. DONE_ATTN may be in a separate message. Only a positive
/// acknowledgement proves native shutdown. A timeout, protocol error or closed socket does not.
pub(crate) async fn confirmed(client: &mut MsClient) -> bool {
    let acknowledgement = tokio::time::timeout(STOP_CONFIRMATION_TIMEOUT, client.cancel_query()).await;
    #[cfg(test)]
    match &acknowledgement {
        Ok(Err(error)) => eprintln!("Native cancellation acknowledgement failed: {error}"),
        Err(_) => {
            eprintln!("Native cancellation acknowledgement exceeded its bounded deadline")
        }
        _ => {}
    }
    matches!(acknowledgement, Ok(Ok(())))
}
