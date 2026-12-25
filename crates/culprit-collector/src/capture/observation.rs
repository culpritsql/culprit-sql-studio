//! A source session writes its own typed pages through the bounded capture writer.
use super::{CaptureStop, writer::ObservationWriter};
use culprit_model::{Error, Result, error_detail::CollectionStop, locate_error};
use culprit_protocol::{
    CaptureSource, CollectionReadFields, CollectionStatus, TelemetryStream, collector_outbox::CaptureReadDomain,
};
use std::collections::HashSet;

/// What ends when a stream ends before its last row.
enum StreamStop {
    /// Only this stream. The source can still read the others.
    Stream(CaptureStop),
    /// The source. It refuses every other stream too.
    Source(CaptureStop),
}

pub(super) async fn observe<D: CaptureReadDomain, S: CaptureSource<D> + ?Sized>(
    source: &mut S,
    files: &ObservationWriter<D>,
    request: &D::Request,
) -> Result<Option<Error>> {
    let description = source.describe().await?;
    files.apply(move |files| files.describe(description)).await?;
    let mut failure = None;
    let streams = D::source_streams(request);
    for (index, stream) in streams.iter().copied().enumerate() {
        match collect_stream(source, files, index, stream).await {
            // Asking it for the other streams would only hide why it stopped.
            Ok(Some(StreamStop::Source(stop))) => {
                let unread = index..streams.len();
                files
                    .apply(move |files| {
                        unread.for_each(|index| files.stop(index, stop.reason, stop.diagnostic()));
                        Ok(())
                    })
                    .await?;
                break;
            }
            Ok(Some(StreamStop::Stream(stop))) => {
                files
                    .apply(move |files| {
                        files.stop(index, stop.reason, stop.diagnostic());
                        Ok(())
                    })
                    .await?
            }
            Ok(None) => files.apply(move |files| files.seal(index)).await?,
            Err(error) if CollectionStop::from_error(&error) == CollectionStop::StorageFailed => return Err(error),
            Err(error) => {
                let recorded = error.clone();
                files
                    .apply(move |files| {
                        files.fail_stream(index, &recorded);
                        Ok(())
                    })
                    .await?;
                failure.get_or_insert(error);
            }
        }
    }
    let complete = files
        .apply(|files| {
            Ok(D::source_streams(&files.manifest.request).iter().all(|stream| {
                files
                    .manifest
                    .files
                    .iter()
                    .any(|file| file.stream == *stream && file.status == CollectionStatus::Complete)
            }))
        })
        .await?;
    if complete {
        let completion = source.finish().await?;
        if D::completion_verified(&completion) {
            files
                .apply(move |files| {
                    files.confirm_source(completion)?;
                    Ok(())
                })
                .await?;
        } else {
            files
                .apply(|files| {
                    let error =
                        locate_error!(CollectionStop::SourceChanged.error(), "capture.source.completion_verified");
                    files.invalidate(CollectionStop::SourceChanged, error.diagnostic());
                    Ok(())
                })
                .await?;
        }
    }
    Ok(failure)
}

async fn collect_stream<D: CaptureReadDomain, S: CaptureSource<D> + ?Sized>(
    source: &mut S,
    files: &ObservationWriter<D>,
    index: usize,
    stream: TelemetryStream,
) -> Result<Option<StreamStop>> {
    let mut cursor: Option<String> = None;
    let mut visited = HashSet::new();
    loop {
        if let Err(reason) = files.apply(move |files| Ok(files.begin_page(index))).await? {
            return Ok(Some(StreamStop::Stream(reason)));
        }
        let page = match source.read_page(stream, cursor.as_deref()).await {
            // A source that refuses the row after a full page ends like one that sends it: with the rows that fit.
            Err(error) if cursor.is_some() && CollectionStop::from_error(&error) == CollectionStop::RowLimit => {
                return Ok(Some(StreamStop::Source(CaptureStop::from_error(error))));
            }
            page => page?,
        };
        match page {
            CollectionReadFields::Stopped(reason) => {
                return Ok(Some(StreamStop::Source(CaptureStop::with_reason(
                    reason,
                    locate_error!(reason.error(), "capture.stream.source_stopped"),
                ))));
            }
            CollectionReadFields::Page { records, next_cursor } => {
                if let Some(reason) = files.apply(move |files| files.write_page(index, &records)).await? {
                    return Ok(Some(StreamStop::Stream(reason)));
                }
                let Some(next) = next_cursor else {
                    return Ok(None);
                };
                let invalid = CollectionStop::InvalidPage;
                let error = if next.is_empty() {
                    Some(locate_error!(invalid.error(), "capture.stream.cursor_present"))
                } else if next.len() > culprit_protocol::MAX_CURSOR_BYTES {
                    Some(locate_error!(invalid.error(), "capture.stream.cursor_bounded"))
                } else if !visited.insert(next.clone()) {
                    Some(locate_error!(invalid.error(), "capture.stream.cursor_advances"))
                } else {
                    None
                };
                if let Some(error) = error {
                    return Ok(Some(StreamStop::Stream(CaptureStop::with_reason(invalid, error))));
                }
                cursor = Some(next);
            }
        }
    }
}
