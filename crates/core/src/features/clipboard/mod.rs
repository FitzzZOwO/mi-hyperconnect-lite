//! UniversalClipboard metadata on MessageCenter topic 2, content on its SDK channel.
mod fetch;
mod mime;
mod serve;

use fetch::{fetch, inline_content};
use serve::serve;

use crate::{
    Result,
    common::epoch_ms,
    protocol::messages::clipboard::TopicAdvertisement,
    session::{Channel, Session, SessionEvent},
};
use anyhow::{Context, ensure};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    sync::{broadcast, watch},
    task::{JoinHandle, JoinSet},
};

const PHONE_SERVICE: &str = crate::protocol::service::CLIPBOARD_PHONE;
const LOCAL_SERVICE: &str = crate::protocol::service::CLIPBOARD_LOCAL;
const TEXT: &str = "text/universal";
const HTML: &str = "text/universal-html";
const BOTH: &str = "text/universal-both-text-html";
const TIMEOUT: Duration = Duration::from_secs(30);
const HISTORY_TTL_MS: u64 = 60_000;
const MAX_LOCAL_HISTORY_ITEMS: usize = 3;
const MAX_CONCURRENT_SERVE_HANDLERS: usize = 4;
const CACHE_MAX_ENTRIES: usize = 64;
/// Comfortably above the 64 MiB single-file inbound clipboard cap so a freshly fetched file
/// is never evicted by its own post-fetch cache prune.
const CACHE_MAX_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
const CACHE_MAX_AGE: Duration = Duration::from_secs(24 * 3600);

/// Subdirectory under the clipboard cache root reserved for inbound fetched files.
pub const INBOUND_CACHE_SUBDIR: &str = "files";
/// Subdirectory under the clipboard cache root reserved for daemon outbound/preview images.
pub const OUTBOUND_IMAGE_CACHE_SUBDIR: &str = "outbound_images";

static CACHE_PRUNE_LOCK: Mutex<()> = Mutex::new(());
static ACTIVE_CACHE_PATHS: Mutex<BTreeMap<PathBuf, usize>> = Mutex::new(BTreeMap::new());

pub(super) struct CachePathGuard(PathBuf);

impl CachePathGuard {
    pub(super) fn acquire(path: PathBuf) -> Self {
        let mut active =
            crate::common::lock_or_recover(&ACTIVE_CACHE_PATHS, "clipboard.active_cache");
        *active.entry(path.clone()).or_insert(0) += 1;
        Self(path)
    }
}

impl Drop for CachePathGuard {
    fn drop(&mut self) {
        let mut active =
            crate::common::lock_or_recover(&ACTIVE_CACHE_PATHS, "clipboard.active_cache");
        if let Some(count) = active.get_mut(&self.0) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                active.remove(&self.0);
            }
        }
    }
}

fn is_reparse_or_symlink(meta: &std::fs::Metadata) -> bool {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(target_os = "windows"))]
    {
        meta.file_type().is_symlink()
    }
}

fn normalize_cache_path(path: &Path) -> PathBuf {
    let base = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    #[cfg(target_os = "windows")]
    {
        let raw = base.to_string_lossy();
        let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
        PathBuf::from(stripped.to_ascii_lowercase())
    }
    #[cfg(not(target_os = "windows"))]
    {
        base
    }
}

fn is_protected_cache_entry(
    entry_path: &Path,
    protect: Option<&Path>,
    active: &BTreeMap<PathBuf, usize>,
) -> bool {
    let entry_norm = normalize_cache_path(entry_path);
    if let Some(target) = protect {
        let target_norm = normalize_cache_path(target);
        if entry_norm == target_norm || target_norm.starts_with(&entry_norm) {
            return true;
        }
    }
    active.keys().any(|active_path| {
        let active_norm = normalize_cache_path(active_path);
        entry_norm == active_norm || active_norm.starts_with(&entry_norm)
    })
}

fn prune_local_history(map: &mut BTreeMap<u8, LocalData>, now_ms: u64) {
    map.retain(|_, v| now_ms.saturating_sub(v.timestamp) <= HISTORY_TTL_MS);
    while map.len() > MAX_LOCAL_HISTORY_ITEMS {
        let Some(oldest_key) = map.iter().min_by_key(|(_, v)| v.timestamp).map(|(k, _)| *k) else {
            break;
        };
        map.remove(&oldest_key);
    }
}

fn dir_size_and_mtime(path: &Path) -> (u64, std::time::SystemTime) {
    let mut total = 0u64;
    let mut newest = std::time::UNIX_EPOCH;
    let mut stack = vec![path.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(meta) = std::fs::symlink_metadata(&cur) else {
            continue;
        };
        if is_reparse_or_symlink(&meta) {
            continue;
        }
        if let Ok(m) = meta.modified()
            && m > newest
        {
            newest = m;
        }
        if meta.is_file() {
            total = total.saturating_add(meta.len());
        } else if meta.is_dir()
            && let Ok(entries) = std::fs::read_dir(&cur)
        {
            for entry in entries.flatten() {
                stack.push(entry.path());
            }
        }
    }
    (total, newest)
}

/// Bounds clipboard cache directories/files to 64 entries, 256 MiB total, and 24 hours age
/// (comfortably above the 64 MiB single-file limit), never deleting `protect` or active fetch dirs.
pub fn prune_cache_dir(dir: &Path) {
    prune_cache_dir_with_protect(dir, None);
}

/// Like [`prune_cache_dir`], additionally protecting `protect` (and any parent dir containing it)
/// and coordinating with concurrent inbound fetches so files in use are never evicted.
pub fn prune_cache_dir_with_protect(dir: &Path, protect: Option<&Path>) {
    let _prune_guard = crate::common::lock_or_recover(&CACHE_PRUNE_LOCK, "clipboard.cache_prune");
    let active_snapshot =
        crate::common::lock_or_recover(&ACTIVE_CACHE_PATHS, "clipboard.active_cache").clone();
    prune_cache_dir_inner(
        dir,
        protect,
        &active_snapshot,
        CACHE_MAX_ENTRIES,
        CACHE_MAX_TOTAL_BYTES,
        CACHE_MAX_AGE,
    );
}

fn prune_cache_dir_inner(
    dir: &Path,
    protect: Option<&Path>,
    active: &BTreeMap<PathBuf, usize>,
    max_entries: usize,
    max_total_bytes: u64,
    max_age: Duration,
) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut items: Vec<(PathBuf, bool, u64, std::time::SystemTime)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if is_reparse_or_symlink(&meta) {
            continue;
        }
        if meta.is_file() {
            let mtime = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
            items.push((path, false, meta.len(), mtime));
        } else if meta.is_dir() {
            let (size, mtime) = dir_size_and_mtime(&path);
            items.push((path, true, size, mtime));
        }
    }
    let cutoff = std::time::SystemTime::now()
        .checked_sub(max_age)
        .unwrap_or(std::time::UNIX_EPOCH);
    items.sort_by_key(|a| std::cmp::Reverse(a.3));
    let mut total_bytes: u64 = 0;
    let mut kept_entries: usize = 0;
    for (path, is_dir, size, mtime) in items {
        if is_protected_cache_entry(&path, protect, active) {
            total_bytes = total_bytes.saturating_add(size);
            kept_entries = kept_entries.saturating_add(1);
            continue;
        }
        if kept_entries >= max_entries
            || total_bytes.saturating_add(size) > max_total_bytes
            || mtime < cutoff
        {
            if is_dir {
                let _ = std::fs::remove_dir_all(&path);
            } else {
                let _ = std::fs::remove_file(&path);
            }
        } else {
            total_bytes = total_bytes.saturating_add(size);
            kept_entries = kept_entries.saturating_add(1);
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClipboardFile {
    pub path: PathBuf,
    pub mime_type: String,
}
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClipboardContent {
    pub text: Option<String>,
    pub html: Option<String>,
    pub files: Vec<ClipboardFile>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClipboardState {
    Running,
    Closed(String),
    Failed(String),
}

#[derive(Clone)]
struct LocalData {
    content: ClipboardContent,
    timestamp: u64,
}
impl LocalData {
    fn mimes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if self.content.text.is_some() || self.content.html.is_some() {
            out.push(mime::code(match (&self.content.text, &self.content.html) {
                (Some(_), Some(_)) => BOTH,
                (_, Some(_)) => HTML,
                _ => TEXT,
            }));
        }
        out.extend(
            self.content
                .files
                .iter()
                .map(|file| mime::code(&file.mime_type)),
        );
        out
    }
    fn file(&self, item: usize) -> Option<&ClipboardFile> {
        let offset = usize::from(self.content.text.is_some() || self.content.html.is_some());
        item.checked_sub(offset)
            .and_then(|n| self.content.files.get(n))
    }
    fn text(&self, item: usize, code: u8) -> Option<&str> {
        if item != 0 {
            return None;
        }
        match mime::name(code) {
            TEXT => self.content.text.as_deref(),
            HTML => self.content.html.as_deref(),
            _ => None,
        }
    }
    fn advertisement(&self, sequence: u8) -> TopicAdvertisement {
        let mimes = self.mimes();
        let advanced = !self.content.files.is_empty()
            || match (&self.content.text, &self.content.html) {
                (_, Some(html)) => html.len() >= 20480,
                (Some(text), None) => text.len() >= 20480,
                _ => false,
            };
        let mut extended = Vec::new();
        if mimes.len() == 1 && mimes[0] == mime::code(TEXT) {
            extended.extend(self.content.text.as_deref().unwrap_or_default().as_bytes());
        } else if mimes.len() == 1 && mimes[0] == mime::code(HTML) {
            extended.extend(self.content.html.as_deref().unwrap_or_default().as_bytes());
        } else if let Some(text) = self.content.html.as_ref().or(self.content.text.as_ref()) {
            // Desktop extension: item index and UTF-8 byte length, little endian.
            extended.extend(0u32.to_le_bytes());
            extended.extend((text.len() as u32).to_le_bytes());
            extended.extend(text.as_bytes());
        }
        // MessageData.extendData is optional. Omit a preview that cannot fit
        // whole instead of cutting UTF-8 or a desktop TLV in the middle. The
        // receiver then requests complete content through this service.
        if extended.len() > 2048 {
            extended.clear();
        }
        TopicAdvertisement {
            sequence,
            advanced,
            mimes,
            extended,
        }
    }
}
#[derive(Clone)]
struct ContextData {
    session: Session,
    cache: PathBuf,
    local: Arc<Mutex<BTreeMap<u8, LocalData>>>,
    channels: Arc<Mutex<Vec<Channel>>>,
    contents: broadcast::Sender<ClipboardContent>,
    generation: Arc<AtomicU64>,
    updates: watch::Sender<()>,
    stop: watch::Sender<bool>,
    service_enabled: Arc<AtomicBool>,
    serve_semaphore: Arc<tokio::sync::Semaphore>,
}
struct ClipboardInner {
    context: ContextData,
    sequence: AtomicU8,
    initial: Mutex<Option<broadcast::Receiver<ClipboardContent>>>,
    state: watch::Receiver<ClipboardState>,
    stop: watch::Sender<bool>,
    task: Mutex<Option<JoinHandle<()>>>,
    closed: AtomicBool,
    control: tokio::sync::Mutex<()>,
}
impl Drop for ClipboardInner {
    fn drop(&mut self) {
        self.stop.send_replace(true);
    }
}
#[derive(Clone)]
pub struct Clipboard {
    inner: Arc<ClipboardInner>,
}
impl Clipboard {
    pub async fn open_with_cache(session: &Session, cache: impl AsRef<Path>) -> Result<Self> {
        Self::open_with_cache_enabled(session, cache, true).await
    }
    pub async fn open_with_cache_enabled(
        session: &Session,
        cache: impl AsRef<Path>,
        enabled: bool,
    ) -> Result<Self> {
        let capability = session.peer_service_data(PHONE_SERVICE).context(
            "phone has not advertised the universalClipboard service; enable cross-device clipboard on the phone and reconnect",
        )?;
        ensure!(
            clipboard_capability_enabled(&capability),
            "phone universalClipboard capability bit is disabled"
        );
        let cache = cache.as_ref().to_path_buf();
        crate::common::ensure_private_dir_sync(&cache)?;
        let (contents, initial) = broadcast::channel(32);
        let (state_tx, state) = watch::channel(ClipboardState::Running);
        let (stop, stopped) = watch::channel(false);
        let incoming = session.events();
        session
            .set_clipboard_active(enabled)
            .await
            .context("failed to configure UniversalClipboard channel")?;
        let (updates, _) = watch::channel(());
        let context = ContextData {
            session: session.clone(),
            cache,
            local: Arc::new(Mutex::new(BTreeMap::new())),
            channels: Arc::new(Mutex::new(Vec::new())),
            contents,
            generation: Arc::new(AtomicU64::new(0)),
            updates,
            stop: stop.clone(),
            service_enabled: Arc::new(AtomicBool::new(enabled)),
            serve_semaphore: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_SERVE_HANDLERS)),
        };
        let task = tokio::spawn(run(context.clone(), stopped, state_tx, incoming));
        session.report_phase(if enabled {
            "clipboard: universalClipboard enabled; text/HTML/images/files use dedicated service"
        } else {
            "clipboard: universalClipboard opened disabled (no inbound fetch until enabled)"
        });
        Ok(Self {
            inner: Arc::new(ClipboardInner {
                context,
                sequence: AtomicU8::new((epoch_ms() % 127) as u8),
                initial: Mutex::new(Some(initial)),
                state,
                stop,
                task: Mutex::new(Some(task)),
                closed: AtomicBool::new(false),
                control: tokio::sync::Mutex::new(()),
            }),
        })
    }
    pub async fn set_enabled(&self, enabled: bool) -> Result<()> {
        let _control = self.inner.control.lock().await;
        if self.inner.closed.load(Ordering::Acquire) {
            return Ok(());
        }
        let context = &self.inner.context;
        if !enabled {
            context.service_enabled.store(false, Ordering::Release);
            context.generation.fetch_add(1, Ordering::AcqRel);
            context.updates.send_replace(());
            crate::common::lock_or_recover(&context.local, "clipboard.local").clear();
            let channels = std::mem::take(&mut *crate::common::lock_or_recover(
                &context.channels,
                "clipboard.channels",
            ));
            for channel in channels {
                let _ = channel.close().await;
            }
        }
        context
            .session
            .set_clipboard_active(enabled)
            .await
            .context("failed to update UniversalClipboard active state")?;
        if enabled {
            context.service_enabled.store(true, Ordering::Release);
        }
        Ok(())
    }
    pub fn subscribe(&self) -> broadcast::Receiver<ClipboardContent> {
        crate::common::lock_or_recover(&self.inner.initial, "clipboard.initial")
            .take()
            .unwrap_or_else(|| self.inner.context.contents.subscribe())
    }
    pub fn state(&self) -> ClipboardState {
        self.inner.state.borrow().clone()
    }
    pub fn closed(&self) -> watch::Receiver<ClipboardState> {
        self.inner.state.clone()
    }
    pub async fn send_text(&self, text: &str) -> Result<()> {
        self.publish(&ClipboardContent {
            text: Some(text.to_owned()),
            ..Default::default()
        })
        .await
    }
    pub async fn publish(&self, content: &ClipboardContent) -> Result<()> {
        let _control = self.inner.control.lock().await;
        ensure!(
            self.inner.context.service_enabled.load(Ordering::Acquire),
            "clipboard sync is disabled"
        );
        ensure!(
            !self.inner.closed.load(Ordering::Acquire),
            "clipboard sync has stopped"
        );
        ensure!(
            self.state() == ClipboardState::Running,
            "UniversalClipboard receiver has ended"
        );
        // Sequence IDs wrap modulo 127: (previous + 1) % 127 (CAS loop avoids 1.95+ API & deprecation).
        let sequence = {
            let mut cur = self.inner.sequence.load(Ordering::Acquire);
            loop {
                let next = (cur + 1) % 127;
                match self.inner.sequence.compare_exchange_weak(
                    cur,
                    next,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => break next,
                    Err(actual) => cur = actual,
                }
            }
        };
        let local = LocalData {
            content: content.clone(),
            timestamp: epoch_ms(),
        };
        let advertisement = local.advertisement(sequence);
        ensure!(
            !advertisement.mimes.is_empty(),
            "clipboard content is empty"
        );
        ensure!(
            advertisement.mimes.len() <= 7,
            "UniversalClipboard supports at most 7 items per publish (text/HTML count as one item)"
        );
        for file in &content.files {
            ensure!(
                tokio::fs::metadata(&file.path).await?.is_file(),
                "clipboard file is not a regular file"
            );
        }
        let frame = TopicAdvertisement::encode(&advertisement)?;
        {
            let mut history =
                crate::common::lock_or_recover(&self.inner.context.local, "clipboard.local");
            history.insert(sequence, local);
            prune_local_history(&mut history, epoch_ms());
        }
        if let Err(err) = self.inner.context.session.send_networking(1, &frame).await {
            let mut history =
                crate::common::lock_or_recover(&self.inner.context.local, "clipboard.local");
            history.remove(&sequence);
            return Err(err);
        }
        self.inner.context.generation.fetch_add(1, Ordering::AcqRel);
        self.inner.context.updates.send_replace(());
        self.inner.context.session.report_phase(format!(
            "clipboard: published sequence={sequence} items={}; retaining content for phone fetch",
            advertisement.mimes.len()
        ));
        Ok(())
    }
    pub async fn close(&self) -> Result<()> {
        if self.inner.closed.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        let deactivated = {
            let _control = self.inner.control.lock().await;
            deactivate(&self.inner.context).await
        };
        self.inner.stop.send_replace(true);
        let task = crate::common::lock_or_recover(&self.inner.task, "clipboard.task").take();
        if let Some(task) = task {
            task.await?;
        }
        deactivated
    }
}

async fn run(
    context: ContextData,
    mut stopped: watch::Receiver<bool>,
    state: watch::Sender<ClipboardState>,
    mut incoming: broadcast::Receiver<SessionEvent>,
) {
    let mut jobs = JoinSet::new();
    let accept_session = context.session.clone();
    let mut acceptance = Box::pin(accept_session.accept_channel(LOCAL_SERVICE));
    let reason = loop {
        tokio::select! {
            _ = stopped.changed() => break "sync stopped".to_owned(),
            event = incoming.recv() => match event {
                Ok(SessionEvent::Disconnected(reason)) => break reason,
                Ok(SessionEvent::Networking { module: 1, data }) => {
                    if !context.service_enabled.load(Ordering::Acquire) {
                        continue;
                    }
                    match TopicAdvertisement::decode(&data) {
                    Ok(items) => for metadata in items {
                        context.session.report_phase(format!("clipboard: phone metadata sequence={} items={} extend={} advanced={}", metadata.sequence, metadata.mimes.len(), metadata.extended.len(), metadata.advanced));
                        let generation = context.generation.fetch_add(1, Ordering::AcqRel) + 1;
                        context.updates.send_replace(());
                        if let Some(content) = inline_content(&metadata) {
                            let _ = context.contents.send(content);
                            continue;
                        }
                        let next = context.clone(); let stop = stopped.clone(); let updates = context.updates.subscribe();
                        jobs.spawn(async move {
                            if !next.service_enabled.load(Ordering::Acquire) {
                                return Ok::<(), anyhow::Error>(());
                            }
                            let content = fetch(&next, &metadata, stop.clone(), generation, updates).await?;
                            if !*stop.borrow()
                                && next.service_enabled.load(Ordering::Acquire)
                                && next.generation.load(Ordering::Acquire) == generation
                                && let Some(content) = content
                            {
                                let _ = next.contents.send(content);
                            }
                            Ok::<(), anyhow::Error>(())
                        });
                    },
                    Err(error) => context.session.report_phase(format!("clipboard metadata decode failed: {error:#}")),
                }
                },
                Ok(_) => {}
                Err(broadcast::error::RecvError::Lagged(skipped)) => {
                    tracing::warn!(
                        "[clipboard] session event stream lagged by {skipped} events; continuing"
                    );
                    continue;
                }
                Err(broadcast::error::RecvError::Closed) => {
                    break "UniversalClipboard Networking receiver ended: channel closed".to_owned();
                }
            },
            channel = &mut acceptance => {
                match channel {
                    Ok(channel) if !context.service_enabled.load(Ordering::Acquire) => {
                        let _ = channel.close().await;
                    }
                    Ok(channel) => {
                        match context.serve_semaphore.clone().try_acquire_owned() {
                            Ok(permit) => {
                                crate::common::lock_or_recover(
                                    &context.channels,
                                    "clipboard.channels",
                                )
                                .push(channel.clone());
                                let next = context.clone();
                                let stop = stopped.clone();
                                jobs.spawn(async move { serve(&next, channel, stop, permit).await });
                            }
                            Err(_) => {
                                tracing::warn!(
                                    "[clipboard] concurrent serve limit reached; closing channel {}",
                                    channel.id()
                                );
                                let _ = channel.close().await;
                            }
                        }
                    },
                    Err(error) => break format!("UniversalClipboard content receiver ended: {error:#}"),
                }
                acceptance = Box::pin(accept_session.accept_channel(LOCAL_SERVICE));
            },
            result = jobs.join_next(), if !jobs.is_empty() => if let Some(result) = result
                && let Err(error) = result.context("clipboard content task aborted").and_then(|v| v)
            {
                context.session.report_phase(format!("clipboard content handler failed: {error:#}"));
            },
        }
    };
    if let Err(error) = deactivate(&context).await {
        context.session.report_phase(format!(
            "failed to deactivate UniversalClipboard channel: {error:#}"
        ));
    }
    context.stop.send_replace(true);
    let channels = std::mem::take(&mut *crate::common::lock_or_recover(
        &context.channels,
        "clipboard.channels",
    ));
    for channel in channels {
        let _ = channel.close().await;
    }
    while jobs.join_next().await.is_some() {}
    state.send_replace(ClipboardState::Closed(reason));
}
async fn deactivate(context: &ContextData) -> Result<()> {
    if !context.service_enabled.swap(false, Ordering::AcqRel) {
        return Ok(());
    }
    context
        .session
        .set_clipboard_active(false)
        .await
        .context("failed to deactivate UniversalClipboard channel")
}
async fn with_channel(
    context: &ContextData,
    stopped: &mut watch::Receiver<bool>,
    updates: &mut watch::Receiver<()>,
) -> Result<Option<Channel>> {
    if *stopped.borrow() || !context.service_enabled.load(Ordering::Acquire) {
        return Ok(None);
    }
    context
        .session
        .report_phase("clipboard: opening phone content service");
    let channel = tokio::select! {
        _ = stopped.changed() => return Ok(None),
        _ = updates.changed() => return Ok(None),
        result = context.session.open_channel(PHONE_SERVICE, crate::session::TRUST_PAIR, context.session.sdk_platform()) => result?,
    };
    if *stopped.borrow() || !context.service_enabled.load(Ordering::Acquire) {
        let _ = channel.close().await;
        return Ok(None);
    }
    crate::common::lock_or_recover(&context.channels, "clipboard.channels").push(channel.clone());
    Ok(Some(channel))
}
async fn release(context: &ContextData, channel: &Channel) {
    let _ = channel.close().await;
    crate::common::lock_or_recover(&context.channels, "clipboard.channels")
        .retain(|value| value.id() != channel.id());
}

fn clipboard_capability_enabled(capability: &[u8]) -> bool {
    // EEA phones advertise the universalClipboard service with empty data
    // even when clipboard is enabled (real PC clients proceed on service
    // presence alone), so only treat an explicit cleared bit as disabled.
    capability.first().is_none_or(|value| value & 1 != 0)
}

#[cfg(test)]
mod tests {
    use super::clipboard_capability_enabled;

    #[test]
    fn capability_accepts_empty_and_set_bit_rejects_cleared_bit() {
        assert!(clipboard_capability_enabled(&[]));
        assert!(clipboard_capability_enabled(&[1]));
        assert!(clipboard_capability_enabled(&[0x03, 0x00]));
        assert!(!clipboard_capability_enabled(&[0]));
        assert!(!clipboard_capability_enabled(&[0x02, 0x01]));
    }

    #[test]
    fn local_history_prunes_by_ttl_and_max_count() {
        use super::{HISTORY_TTL_MS, LocalData, MAX_LOCAL_HISTORY_ITEMS, prune_local_history};
        use std::collections::BTreeMap;
        let now = 200_000u64;
        let mut map = BTreeMap::new();
        map.insert(
            0,
            LocalData {
                content: super::ClipboardContent::default(),
                timestamp: now - HISTORY_TTL_MS - 1,
            },
        );
        for i in 1..=5u8 {
            map.insert(
                i,
                LocalData {
                    content: super::ClipboardContent::default(),
                    timestamp: now - (6 - u64::from(i)),
                },
            );
        }
        prune_local_history(&mut map, now);
        assert!(!map.contains_key(&0));
        assert_eq!(map.len(), MAX_LOCAL_HISTORY_ITEMS);
        assert!(map.contains_key(&5));
        assert!(map.contains_key(&4));
        assert!(map.contains_key(&3));
    }

    #[test]
    fn cache_limit_exceeds_single_file_cap_and_protects_active_and_explicit_paths() {
        use super::{
            CACHE_MAX_TOTAL_BYTES, CachePathGuard, prune_cache_dir_inner,
            prune_cache_dir_with_protect,
        };
        use std::{collections::BTreeMap, time::Duration};
        const {
            assert!(CACHE_MAX_TOTAL_BYTES >= 256 * 1024 * 1024);
            assert!(CACHE_MAX_TOTAL_BYTES > 64 * 1024 * 1024);
        }

        let dir = std::env::temp_dir().join(format!("mhc-cb-prune-{}", uuid::Uuid::new_v4()));
        let active_dir = dir.join("active-job");
        let protected_dir = dir.join("protected-job");
        let stale_dir = dir.join("stale-job");
        std::fs::create_dir_all(&active_dir).unwrap();
        std::fs::create_dir_all(&protected_dir).unwrap();
        std::fs::create_dir_all(&stale_dir).unwrap();
        let active_file = active_dir.join("in_flight.bin");
        let protected_file = protected_dir.join("done.bin");
        let stale_file = stale_dir.join("old.bin");
        std::fs::write(&active_file, vec![1u8; 4096]).unwrap();
        std::fs::write(&protected_file, vec![2u8; 4096]).unwrap();
        std::fs::write(&stale_file, vec![3u8; 4096]).unwrap();

        let _guard = CachePathGuard::acquire(active_dir.clone());
        let active_snap =
            crate::common::lock_or_recover(&super::ACTIVE_CACHE_PATHS, "clipboard.active_cache")
                .clone();
        // Force a tiny byte cap (1 byte) so only protected and active paths survive.
        prune_cache_dir_inner(
            &dir,
            Some(&protected_file),
            &active_snap,
            10,
            1,
            Duration::from_secs(3600),
        );
        assert!(active_file.exists());
        assert!(protected_file.exists());
        assert!(!stale_file.exists());

        // Public API with protect works and leaves active dir alone.
        prune_cache_dir_with_protect(&dir, Some(&protected_file));
        assert!(active_file.exists());
        assert!(protected_file.exists());

        drop(_guard);
        let empty: BTreeMap<std::path::PathBuf, usize> = BTreeMap::new();
        prune_cache_dir_inner(&dir, None, &empty, 10, 1, Duration::from_secs(3600));
        assert!(!active_file.exists());
        assert!(!protected_file.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
