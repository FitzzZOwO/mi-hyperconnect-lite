//! UniversalClipboard request serving.
use std::path::Path;

use crate::Result;
use anyhow::Context;
use prost::Message as _;
use tokio::sync::watch;

use super::{BOTH, ContextData, TIMEOUT, mime, release};
use crate::{
    features::files::channel as channel_file,
    protocol::messages::clipboard::{
        ClipboardEnvelope, ClipboardFileContentRequest, ClipboardFileFailure,
        ClipboardFileInfoMeta, ClipboardFileInfoRequest, ClipboardFileInfoResponse,
        ClipboardFileInfoRow, ClipboardHistoryItem, ClipboardHistoryRequest,
        ClipboardHistoryResponse, ClipboardTextRequest, ClipboardTextResponse, ClipboardThumbnail,
        KIND_FILE_CONTENT_REQUEST, KIND_FILE_FAILURE, KIND_FILE_INFO_REQUEST,
        KIND_FILE_INFO_RESPONSE, KIND_HISTORY_REQUEST, KIND_HISTORY_RESPONSE, KIND_TEXT_REQUEST,
        KIND_TEXT_RESPONSE,
    },
    session::{Channel, ChannelEvent},
};
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
const SERVE_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

pub(super) async fn serve(
    context: &ContextData,
    channel: Channel,
    mut stopped: watch::Receiver<bool>,
    _permit: tokio::sync::OwnedSemaphorePermit,
) -> Result<()> {
    if *stopped.borrow()
        || !context
            .service_enabled
            .load(std::sync::atomic::Ordering::Acquire)
    {
        release(context, &channel).await;
        return Ok(());
    }
    let mut incoming = channel.subscribe();
    let result = async {
        loop {
            if *stopped.borrow()
                || !context
                    .service_enabled
                    .load(std::sync::atomic::Ordering::Acquire)
            {
                return Ok(());
            }
            let event = tokio::select! {
                _ = stopped.changed() => return Ok(()),
                result = tokio::time::timeout(SERVE_IDLE_TIMEOUT, incoming.recv()) => match result {
                    Ok(Ok(event)) => event,
                    Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped))) => {
                        tracing::warn!(
                            "[clipboard] serve receiver lagged; skipped {skipped} event(s)"
                        );
                        continue;
                    }
                    Ok(Err(err @ tokio::sync::broadcast::error::RecvError::Closed)) => {
                        return Err(err.into());
                    }
                    Err(_) => return Ok(()),
                },
            };
            if !context
                .service_enabled
                .load(std::sync::atomic::Ordering::Acquire)
            {
                return Ok(());
            }
            let data = match event {
                ChannelEvent::Closed(_) => return Ok(()),
                ChannelEvent::Data(data) => data,
            };
            if channel_file::decode(&data)?.is_some() {
                continue;
            }
            match ClipboardEnvelope::decode(data.as_slice()) {
                Ok(env) => {
                    let handled = tokio::select! {
                        _ = stopped.changed() => return Ok(()),
                        res = async {
                            match env.kind() {
                                KIND_TEXT_REQUEST => {
                                    serve_text(
                                        context,
                                        &channel,
                                        env.text_request.unwrap_or_default(),
                                    )
                                    .await
                                }
                                KIND_FILE_INFO_REQUEST => {
                                    serve_file_info(
                                        context,
                                        &channel,
                                        env.file_info_request.unwrap_or_default(),
                                    )
                                    .await
                                }
                                KIND_FILE_CONTENT_REQUEST => {
                                    serve_file_content(
                                        context,
                                        &channel,
                                        env.file_content_request.unwrap_or_default(),
                                    )
                                    .await
                                }
                                KIND_HISTORY_REQUEST => {
                                    serve_history(
                                        context,
                                        &channel,
                                        env.history_request.unwrap_or_default(),
                                    )
                                    .await
                                }
                                _ => Ok(()),
                            }
                        } => res,
                    };
                    handled?;
                }
                Err(error) => {
                    context.session.report_phase(format!(
                        "clipboard: failed to decode phone message: {error:#}"
                    ));
                }
            }
        }
    }
    .await;
    release(context, &channel).await;
    result
}

const MAX_HISTORY_THUMBNAIL_SOURCE_BYTES: u64 = 20 * 1024 * 1024;
const MAX_HISTORY_THUMBNAILS: usize = 3;

fn image_thumbnail(path: &Path) -> Result<String> {
    let meta = std::fs::metadata(path)
        .with_context(|| format!("failed to stat clipboard image {}", path.display()))?;
    anyhow::ensure!(
        meta.len() <= MAX_HISTORY_THUMBNAIL_SOURCE_BYTES,
        "clipboard image exceeds thumbnail size cap ({} bytes)",
        meta.len()
    );
    let image = crate::common::open_image_limited(path)
        .with_context(|| format!("failed to decode clipboard image {}", path.display()))?;
    let thumbnail = image.thumbnail(160, 160);
    let mut bytes = std::io::Cursor::new(Vec::new());
    thumbnail
        .write_to(&mut bytes, image::ImageFormat::Png)
        .context("failed to encode clipboard thumbnail")?;
    Ok(BASE64.encode(bytes.into_inner()))
}

async fn serve_text(
    context: &ContextData,
    channel: &Channel,
    request: ClipboardTextRequest,
) -> Result<()> {
    let sequence = request.sequence() as u8;
    let item = request.item() as usize;
    let code = request.code() as u8;
    let local = {
        let mut map = crate::common::lock_or_recover(&context.local, "clipboard.local");
        super::prune_local_history(&mut map, crate::common::epoch_ms());
        map.get(&sequence).cloned()
    };
    context.session.report_phase(format!(
        "clipboard: phone requested text sequence={sequence} item={item}"
    ));
    let text = local.as_ref().and_then(|value| value.text(item, code));
    let response = ClipboardEnvelope {
        kind: Some(KIND_TEXT_RESPONSE),
        text_response: Some(ClipboardTextResponse {
            sequence: Some(u32::from(sequence)),
            item: Some(item as u64),
            code: Some(u32::from(code)),
            status: text.is_none().then_some(1),
            text: text.map(str::to_owned),
        }),
        ..Default::default()
    };
    channel.send(&response.encode_to_vec()).await?;
    Ok(())
}

async fn serve_file_info(
    context: &ContextData,
    channel: &Channel,
    request: ClipboardFileInfoRequest,
) -> Result<()> {
    let sequence = request.sequence() as u8;
    let local = {
        let mut map = crate::common::lock_or_recover(&context.local, "clipboard.local");
        super::prune_local_history(&mut map, crate::common::epoch_ms());
        map.get(&sequence).cloned()
    };
    context.session.report_phase(format!(
        "clipboard: phone requested file info sequence={sequence}"
    ));
    let mut items = Vec::new();
    if let Some(local) = local.as_ref() {
        for item in 0..local.mimes().len() {
            if let Some(file) = local.file(item)
                && let Ok(metadata) = tokio::fs::metadata(&file.path).await
            {
                items.push(ClipboardFileInfoRow {
                    index: Some(item as u64),
                    info: Some(ClipboardFileInfoMeta {
                        name: Some(
                            file.path
                                .file_name()
                                .context("local clipboard filename is empty")?
                                .to_string_lossy()
                                .into_owned(),
                        ),
                        size: Some(metadata.len()),
                    }),
                });
            }
        }
    }
    let response = ClipboardEnvelope {
        kind: Some(KIND_FILE_INFO_RESPONSE),
        file_info_response: Some(ClipboardFileInfoResponse {
            sequence: Some(u32::from(sequence)),
            status: items.is_empty().then_some(1),
            items,
        }),
        ..Default::default()
    };
    channel.send(&response.encode_to_vec()).await?;
    Ok(())
}

async fn serve_file_content(
    context: &ContextData,
    channel: &Channel,
    request: ClipboardFileContentRequest,
) -> Result<()> {
    let sequence = request.sequence() as u8;
    let item = request.item() as usize;
    let local = {
        let mut map = crate::common::lock_or_recover(&context.local, "clipboard.local");
        super::prune_local_history(&mut map, crate::common::epoch_ms());
        map.get(&sequence).cloned()
    };
    context.session.report_phase(format!(
        "clipboard: phone requested file content sequence={sequence} item={item}"
    ));
    if let Some(file) = local.as_ref().and_then(|value| value.file(item)) {
        let name = file
            .path
            .file_name()
            .context("local clipboard filename is empty")?
            .to_string_lossy()
            .into_owned();
        channel_file::send_file(channel, &file.path, &name, &file.mime_type, "", TIMEOUT).await?;
    } else {
        let response = ClipboardEnvelope {
            kind: Some(KIND_FILE_FAILURE),
            file_failure: Some(ClipboardFileFailure {
                sequence: Some(u32::from(sequence)),
                item: Some(item as u64),
                status: Some(1),
            }),
            ..Default::default()
        };
        channel.send(&response.encode_to_vec()).await?;
    }
    Ok(())
}

async fn serve_history(
    context: &ContextData,
    channel: &Channel,
    request: ClipboardHistoryRequest,
) -> Result<()> {
    let all = {
        let mut map = crate::common::lock_or_recover(&context.local, "clipboard.local");
        super::prune_local_history(&mut map, crate::common::epoch_ms());
        map.clone()
    };
    let mut items = Vec::new();
    let mut thumbnails_generated = 0usize;
    for (sequence, local) in &all {
        if local.timestamp < request.timestamp() {
            continue;
        }
        let mut thumbnails = Vec::new();
        for (item, code) in local.mimes().into_iter().enumerate() {
            let mut thumbnail = ClipboardThumbnail {
                code: Some(u32::from(code)),
                ..Default::default()
            };
            if let Some(file) = local.file(item) {
                if let Some(name) = file.path.file_name() {
                    thumbnail.name = Some(name.to_string_lossy().into_owned());
                }
                if let Ok(metadata) = tokio::fs::metadata(&file.path).await {
                    thumbnail.size = Some(metadata.len());
                }
                if file.mime_type.starts_with("image/")
                    && thumbnails_generated < MAX_HISTORY_THUMBNAILS
                    && thumbnail
                        .size
                        .is_some_and(|sz| sz <= MAX_HISTORY_THUMBNAIL_SOURCE_BYTES)
                {
                    thumbnails_generated += 1;
                    let path = file.path.clone();
                    match tokio::task::spawn_blocking(move || image_thumbnail(&path)).await {
                        Ok(Ok(encoded)) => thumbnail.text = Some(encoded),
                        Ok(Err(error)) => {
                            tracing::warn!(
                                "[clipboard] failed to generate thumbnail sequence={sequence} item={item}: {error:#}"
                            );
                        }
                        Err(error) => {
                            tracing::warn!(
                                "[clipboard] thumbnail task failed sequence={sequence} item={item}: {error:#}"
                            );
                        }
                    }
                }
            } else if let Some(text) = local.content.html.as_ref().or(local.content.text.as_ref()) {
                thumbnail.size = Some(text.len() as u64);
                let end = text
                    .char_indices()
                    .take_while(|(index, ch)| index + ch.len_utf8() <= 2048)
                    .last()
                    .map(|(index, ch)| index + ch.len_utf8())
                    .unwrap_or(0);
                thumbnail.text = Some(text[..end].to_owned());
                let complete = end == text.len() && code != mime::code(BOTH);
                thumbnail.complete = complete.then_some(true);
            }
            thumbnails.push(thumbnail);
        }
        items.push(ClipboardHistoryItem {
            sequence: Some(u32::from(*sequence)),
            timestamp: Some(local.timestamp),
            thumbnails,
        });
    }
    let last_sequence = all
        .iter()
        .max_by_key(|(_, value)| value.timestamp)
        .map(|(sequence, _)| u32::from(*sequence));
    let response = ClipboardEnvelope {
        kind: Some(KIND_HISTORY_RESPONSE),
        history_response: Some(ClipboardHistoryResponse {
            last_sequence,
            status: items.is_empty().then_some(1),
            items,
        }),
        ..Default::default()
    };
    channel.send(&response.encode_to_vec()).await?;
    Ok(())
}
