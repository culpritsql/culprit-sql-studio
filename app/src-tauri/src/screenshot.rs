//! A picture of part of the window, taken by the webview itself so it is exactly what is on screen (scroll positions,
//! canvases, the current theme), copied to the clipboard as PNG.

#[cfg(not(target_os = "macos"))]
use culprit_model::error::ErrorCode;
use culprit_model::{
    error::{Error, Result},
    t,
};
use serde::Deserialize;

const MAX_SCREENSHOT_DIMENSION: f64 = 16_384.0;

/// Part of the window in CSS pixels, from its top left corner.
#[derive(Debug, Clone, Copy, Deserialize)]
pub struct Area {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

impl Area {
    pub fn validate(self) -> Result<Self> {
        let valid = self.x.is_finite()
            && self.y.is_finite()
            && self.width.is_finite()
            && self.height.is_finite()
            && self.width > 0.0
            && self.width <= MAX_SCREENSHOT_DIMENSION
            && self.height > 0.0
            && self.height <= MAX_SCREENSHOT_DIMENSION;
        if valid { Ok(self) } else { Err(Error::invalid(t!("desktop.screenshot.invalid_area"))) }
    }
}

/// Snapshot `area` at the screen's resolution and put it on the clipboard.
#[cfg(target_os = "macos")]
pub async fn copy(webview: &tauri::Webview, area: Area, language: culprit_model::i18n::LanguageContext) -> Result<()> {
    use std::sync::Mutex;

    use block2::RcBlock;
    use objc2::MainThreadMarker;
    use objc2_app_kit::NSImage;
    use objc2_core_foundation::{CGPoint, CGRect, CGSize};
    use objc2_foundation::NSError;
    use objc2_web_kit::{WKSnapshotConfiguration, WKWebView};

    let area = language.run(|| area.validate())?;
    let (tx, rx) = tokio::sync::oneshot::channel::<Result<()>>();
    let callback_language = language.clone();
    webview
        .with_webview(move |platform| {
            let language = callback_language.clone();
            // WebKit hands the picture back later, on the main thread, through a block that may be called only once.
            let reply = Mutex::new(Some(tx));
            let send = move |result: Result<()>| {
                if let Some(tx) = reply.lock().ok().and_then(|mut tx| tx.take()) {
                    let _ = tx.send(result);
                }
            };
            let Some(mtm) = MainThreadMarker::new() else {
                return send(Err(Error::internal(language.run(|| t!("desktop.screenshot.not_main_thread")))));
            };
            // SAFETY: on macOS the platform webview is the window's WKWebView, alive for this call.
            let view: &WKWebView = unsafe { &*platform.inner().cast() };
            // SAFETY: the main-thread marker establishes that this WebKit configuration is created on the main thread.
            let config = unsafe { WKSnapshotConfiguration::new(mtm) };
            // SAFETY: the live configuration is on the main thread. The setter stores a CGRect by value with
            // finite coordinates and positive, capped dimensions. View containment affects the snapshot content,
            // since the setter neither indexes the view nor dereferences any part of the rectangle.
            // The shipped Apple Silicon app runs on macOS versions that support setAfterScreenUpdates.
            unsafe {
                config.setRect(CGRect::new(CGPoint::new(area.x, area.y), CGSize::new(area.width, area.height)));
                // The UI hides the screenshot button (and any toast) first; wait for that frame.
                config.setAfterScreenUpdates(true);
            }
            let done = RcBlock::new(move |image: *mut NSImage, error: *mut NSError| {
                // SAFETY: WebKit passes either a valid image or a valid error, each null otherwise.
                let result = language.run(|| match (unsafe { image.as_ref() }, unsafe { error.as_ref() }) {
                    (Some(image), _) => macos::png(image).and_then(|png| macos::copy(&png)),
                    (None, Some(error)) => Err(Error::internal(t!(
                        "desktop.screenshot.failed_reason",
                        error = error.localizedDescription().to_string()
                    ))),
                    (None, None) => Err(Error::internal(t!("desktop.screenshot.failed"))),
                });
                send(result);
            });
            // SAFETY: the view and configuration are live on the main thread. The heap block has WebKit's expected
            // NSImage/NSError signature and WebKit retains it for its asynchronous main-thread completion.
            unsafe { view.takeSnapshotWithConfiguration_completionHandler(Some(&config), &done) };
        })
        .map_err(|e| {
            Error::internal(language.run(|| t!("desktop.screenshot.window_unreachable", error = e.to_string())))
        })?;
    rx.await.map_err(|_| Error::internal(language.run(|| t!("desktop.screenshot.window_closed"))))?
}

#[cfg(target_os = "macos")]
mod macos {
    use culprit_model::{
        error::{Error, Result},
        t,
    };
    use objc2::rc::Retained;
    use objc2_app_kit::{NSBitmapImageFileType, NSBitmapImageRep, NSImage, NSPasteboard, NSPasteboardTypePNG};
    use objc2_foundation::{NSData, NSDictionary};

    /// The image as PNG at its full pixel size (twice the CSS size on a Retina screen).
    pub fn png(image: &NSImage) -> Result<Retained<NSData>> {
        let failed = || Error::internal(t!("desktop.screenshot.png_failed"));
        let tiff = image.TIFFRepresentation().ok_or_else(failed)?;
        let bitmap = NSBitmapImageRep::imageRepWithData(&tiff).ok_or_else(failed)?;
        // SAFETY: PNG is a supported bitmap representation type. The empty properties dictionary supplies no overrides.
        unsafe { bitmap.representationUsingType_properties(NSBitmapImageFileType::PNG, &NSDictionary::new()) }
            .ok_or_else(failed)
    }

    /// Replace the clipboard with the PNG, as the system's own screenshots do.
    pub fn copy(png: &NSData) -> Result<()> {
        let board = NSPasteboard::generalPasteboard();
        board.clearContents();
        // SAFETY: AppKit exports NSPasteboardTypePNG as an immutable process-lifetime pasteboard type string.
        if board.setData_forType(Some(png), unsafe { NSPasteboardTypePNG }) {
            Ok(())
        } else {
            Err(Error::internal(t!("desktop.screenshot.clipboard_failed")))
        }
    }
}

#[cfg(not(target_os = "macos"))]
pub async fn copy(_webview: &tauri::Webview, area: Area, language: culprit_model::i18n::LanguageContext) -> Result<()> {
    language.run(|| {
        area.validate()?;
        Err(Error::new(ErrorCode::Unsupported, t!("desktop.screenshot.unsupported")))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn screenshot_area_rejects_non_finite_non_positive_and_oversized_dimensions() {
        assert!(Area { x: 0.0, y: 0.0, width: 800.0, height: 600.0 }.validate().is_ok());
        assert!(Area { x: f64::NAN, y: 0.0, width: 100.0, height: 100.0 }.validate().is_err());
        assert!(Area { x: 0.0, y: 0.0, width: 0.0, height: 100.0 }.validate().is_err());
        assert!(Area { x: 0.0, y: 0.0, width: -10.0, height: 100.0 }.validate().is_err());
        assert!(Area { x: 0.0, y: 0.0, width: 20_000.0, height: 100.0 }.validate().is_err());
    }
}
