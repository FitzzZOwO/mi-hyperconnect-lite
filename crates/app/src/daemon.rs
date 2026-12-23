//! Background Tokio runtime orchestrating persistent mDNS watching, QR login,
//! multi-device simultaneous Lyra sessions (phone + tablet online together!),
//! MiShare bidirectional transfer (with directory expansion), and centralized
//! cross-device clipboard sync with zero idle churn.
use mi_core::{
    Account, AccountRecord, AccountStore, AppConfig, ConnectOptions, DeviceProfile, QrLogin,
    ServiceRegion, Session,
    clipboard::{Clipboard, ClipboardContent, ClipboardFile},
    discovery::{self, DeviceEndpoint, MdnsEvent, MdnsWatcher},
    identity::qr::fetch_user_profile,
    mishare::{MiShare, TransferEvent},
    paths,
    session::SessionEvent,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};
use tokio::sync::mpsc as tmpsc;

type PeerKey = (Ipv4Addr, u16);

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum DaemonCommand {
    StartQrLogin,
    CancelQrLogin,
    Logout,
    RefreshDevices,
    ConnectDevice(DeviceEndpoint),
    SendFiles(DeviceEndpoint, Vec<PathBuf>),
    RespondIncomingOffer { offer_id: u64, accept: bool },
    UpdateConfig(AppConfig),
    UpdateWindowPos { is_send: bool, pos: [f32; 2] },
    StartService,
    Shutdown,
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TransferSnapshot {
    pub direction: String,
    pub filename: String,
    pub transferred: u64,
    pub total: u64,
    pub status: String,
    pub done: bool,
    pub failed: bool,
    #[serde(default = "default_true")]
    pub show_popup: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IncomingOffer {
    pub id: u64,
    pub peer: String,
    pub filename: String,
    pub file_count: usize,
    pub total_bytes: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum DaemonEvent {
    AccountUpdated(Option<AccountRecord>),
    QrReady {
        png_bytes: Vec<u8>,
    },
    QrStatus(String),
    DevicesUpdated(Vec<DeviceEndpoint>),
    ConnectedPeersUpdated(Vec<PeerKey>),
    AppendSendFiles(Vec<PathBuf>),
    SessionState(String),
    TransferUpdated(Option<TransferSnapshot>),
    IncomingOffers(Vec<IncomingOffer>),
    ClipboardToast {
        direction: String,
        preview: String,
        #[serde(default)]
        kind: String,
        #[serde(default)]
        meta: String,
        #[serde(default)]
        thumb_path: Option<String>,
    },
    Log(String),
}

pub type PeerConfirmOfferFn = Arc<
    dyn Fn(String, &[mi_core::mishare::FileInfo]) -> tokio::sync::oneshot::Receiver<bool>
        + Send
        + Sync
        + 'static,
>;

// Keep confirmation separate from transfer progress so concurrent peers cannot overwrite it.
type OfferQueue = BTreeMap<u64, (IncomingOffer, tokio::sync::oneshot::Sender<bool>)>;
#[derive(Default)]
struct IncomingOfferBroker {
    #[cfg(target_os = "linux")]
    next_id: AtomicU64,
    pending: Mutex<OfferQueue>,
}
impl IncomingOfferBroker {
    fn emit_pending(pending: &OfferQueue, emit: &impl Fn(DaemonEvent)) {
        emit(DaemonEvent::IncomingOffers(
            pending.values().map(|(offer, _)| offer.clone()).collect(),
        ));
    }

    fn respond(&self, id: u64, accept: bool, emit: &impl Fn(DaemonEvent)) {
        let mut pending = lock_unpoisoned(&self.pending);
        if let Some((_, reply)) = pending.remove(&id) {
            let _ = reply.send(accept);
            Self::emit_pending(&pending, emit);
        }
    }

    fn clear(&self, emit: &impl Fn(DaemonEvent)) {
        let mut pending = lock_unpoisoned(&self.pending);
        if !pending.is_empty() {
            for (_, (_, reply)) in std::mem::take(&mut *pending) {
                let _ = reply.send(false);
            }
            Self::emit_pending(&pending, emit);
        }
    }

    #[cfg(target_os = "linux")]
    fn callback(
        self: &Arc<Self>,
        emit: impl Fn(DaemonEvent) + Send + Sync + Clone + 'static,
    ) -> PeerConfirmOfferFn {
        let broker = self.clone();
        Arc::new(move |peer, files| {
            let (reply, rx) = tokio::sync::oneshot::channel();
            let id = broker.next_id.fetch_add(1, Ordering::Relaxed);
            let offer = IncomingOffer {
                id,
                peer: peer.chars().take(160).collect(),
                filename: files
                    .first()
                    .map(|f| f.name.chars().take(160).collect())
                    .unwrap_or_default(),
                file_count: files.len(),
                total_bytes: files.iter().fold(0u64, |acc, f| acc.saturating_add(f.size)),
            };
            {
                let mut pending = lock_unpoisoned(&broker.pending);
                if pending.len() >= 16 {
                    let _ = reply.send(false);
                    return rx;
                }
                pending.insert(id, (offer, reply));
                Self::emit_pending(&pending, &emit);
            }
            let broker = broker.clone();
            let emit = emit.clone();
            tokio::spawn(async move {
                let start = tokio::time::Instant::now();
                loop {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    let expired = {
                        let pending = lock_unpoisoned(&broker.pending);
                        let Some((_, response)) = pending.get(&id) else {
                            break;
                        };
                        response.is_closed() || start.elapsed() >= Duration::from_secs(59)
                    };
                    if expired {
                        broker.respond(id, false, &emit);
                        break;
                    }
                }
            });
            rx
        })
    }
}

pub struct DaemonHandle {
    pub tx: tmpsc::Sender<DaemonCommand>,
    pub rx: mpsc::Receiver<DaemonEvent>,
    pub is_remote_ipc: bool,
    pub shutdown_flushed: Option<Arc<(Mutex<bool>, std::sync::Condvar)>>,
}

impl DaemonHandle {
    /// Sends `DaemonCommand::Shutdown` and waits up to `timeout` for the IPC writer thread
    /// to flush it onto the socket so closing the GUI process never drops the exit command.
    pub fn send_shutdown_and_flush(&self, timeout: Duration) {
        let _ = self.tx.try_send(DaemonCommand::Shutdown);
        if let Some(ref flushed) = self.shutdown_flushed {
            let (lock, cvar) = &**flushed;
            let guard = lock_unpoisoned(lock);
            let _ = cvar.wait_timeout_while(guard, timeout, |done| !*done);
        }
    }
}

struct SupervisedTask {
    active_worker: Arc<Mutex<Option<tokio::task::AbortHandle>>>,
    monitor: tokio::task::JoinHandle<()>,
}

impl SupervisedTask {
    fn is_finished(&self) -> bool {
        self.monitor.is_finished()
    }

    fn abort(&self) {
        if let Some(handle) = lock_unpoisoned(&self.active_worker).take() {
            handle.abort();
        }
        self.monitor.abort();
    }
}

impl Drop for SupervisedTask {
    fn drop(&mut self) {
        self.abort();
    }
}

struct ConnectedPeer {
    endpoint: DeviceEndpoint,
    session: Session,
    events: tokio::sync::broadcast::Receiver<SessionEvent>,
    receive_task: SupervisedTask,
    clipboard_task: SupervisedTask,
}

impl ConnectedPeer {
    fn abort_workers(self) -> Session {
        self.receive_task.abort();
        self.clipboard_task.abort();
        self.session
    }
}

type PeerClipboardMap = Arc<Mutex<BTreeMap<PeerKey, (u64, String, Clipboard)>>>;

#[derive(Clone)]
struct SharedClipboardState {
    cache_dir: PathBuf,
    outbound_dir: PathBuf,
    peers: PeerClipboardMap,
    last_text: Arc<Mutex<String>>,
    last_img_hash: Arc<AtomicU64>,
    last_seq: Arc<AtomicU32>,
    #[cfg(not(windows))]
    baseline_pending: Arc<AtomicBool>,
}

enum ConfigSaveMsg {
    Full {
        autostart_changed: bool,
        shell_changed: bool,
    },
    WindowPos {
        is_send: bool,
        pos: [f32; 2],
    },
}

struct SendCancelGuard {
    task: mi_core::mishare::TransferTask,
    owned_session: Option<Session>,
}

impl SendCancelGuard {
    fn take_owned_session(&mut self) -> Option<Session> {
        self.owned_session.take()
    }
}

impl Drop for SendCancelGuard {
    fn drop(&mut self) {
        self.task.cancel();
        if let Some(sess) = self.owned_session.take()
            && let Ok(rt) = tokio::runtime::Handle::try_current()
        {
            rt.spawn(async move {
                let _ = sess.close().await;
            });
        }
    }
}

static NEXT_CLIP_PEER_GEN: AtomicU64 = AtomicU64::new(1);

fn current_os_clipboard_seq() -> u32 {
    #[cfg(windows)]
    {
        // SAFETY: `GetClipboardSequenceNumber` takes no arguments and returns a monotonic u32.
        unsafe { win_clip::GetClipboardSequenceNumber() }
    }
    #[cfg(not(windows))]
    {
        0
    }
}

fn should_baseline_on_sync_enable(was_enabled: bool, is_enabled: bool) -> bool {
    !was_enabled && is_enabled
}

fn should_end_session_on_receive_error(session_closed: bool, _err: &str) -> bool {
    session_closed
}

fn resolve_receive_policy(
    auto_accept_flag: Arc<AtomicBool>,
    confirm_offer: Option<PeerConfirmOfferFn>,
    peer_name: String,
) -> Option<mi_core::mishare::ReceivePolicy> {
    let cb = confirm_offer?;
    let confirm_cb: mi_core::mishare::OfferConfirmFn =
        Arc::new(move |files: &[mi_core::mishare::FileInfo]| {
            if auto_accept_flag.load(Ordering::Acquire) {
                let (tx, rx) = tokio::sync::oneshot::channel();
                let _ = tx.send(true);
                return rx;
            }
            cb(peer_name.clone(), files)
        });
    Some(mi_core::mishare::ReceivePolicy::Confirm(confirm_cb))
}

struct PeerClipboardGuard {
    peers: PeerClipboardMap,
    key: PeerKey,
    peer_gen: u64,
}

impl Drop for PeerClipboardGuard {
    fn drop(&mut self) {
        let mut g = lock_unpoisoned(&self.peers);
        if g.get(&self.key)
            .is_some_and(|(cur_gen, _, _)| *cur_gen == self.peer_gen)
        {
            g.remove(&self.key);
        }
    }
}

fn emit_send_terminal(
    emit: &dyn Fn(DaemonEvent),
    cfg: &Arc<Mutex<AppConfig>>,
    direction: &str,
    filename: &str,
    status: &str,
    show_popup: bool,
) {
    let _ = cfg;
    emit(DaemonEvent::TransferUpdated(Some(TransferSnapshot {
        direction: direction.into(),
        filename: filename.into(),
        transferred: 0,
        total: 1,
        status: status.into(),
        done: true,
        failed: true,
        show_popup,
    })));
}

async fn connect_with_p2p(
    acc: &Account,
    mut ep: DeviceEndpoint,
    device_name: String,
) -> (DeviceEndpoint, Result<Session, String>) {
    let wlan = tokio::task::spawn_blocking(mi_core::transport::p2p_win::detect_windows_wlan)
        .await
        .ok()
        .flatten();
    if let Some(ref w) = wlan
        && let Some(wired_ip) = mi_core::discovery::prefer_other_interface_in_subnet(
            ep.ip,
            ep.local_ip,
            &w.interface_name,
        )
    {
        tracing::info!(
            "preferring non-WLAN interface {} over {} for {}",
            wired_ip,
            ep.local_ip,
            ep.name
        );
        ep.local_ip = wired_ip;
    }
    let opts = ConnectOptions {
        device_name,
        wifi_capabilities: wlan
            .as_ref()
            .map(|_| mi_core::WifiCapabilities::gc_capable()),
        p2p_device_address: wlan.as_ref().map(|w| w.mac_address.clone()),
        ..Default::default()
    };
    let res = Session::connect(acc, &ep, opts)
        .await
        .map_err(|e| format!("{e:#}"));
    if let Ok(ref sess) = res
        && let Some(w) = wlan
    {
        mi_core::transport::p2p_win::spawn_inbound_p2p_handler(
            sess.clone(),
            w.interface_name,
            w.mac_address,
        );
    }
    (ep, res)
}

impl SharedClipboardState {
    fn new(cache_root: PathBuf) -> Self {
        let cache_dir = cache_root.join(mi_core::clipboard::INBOUND_CACHE_SUBDIR);
        let outbound_dir = cache_root.join(mi_core::clipboard::OUTBOUND_IMAGE_CACHE_SUBDIR);
        Self {
            cache_dir,
            outbound_dir,
            peers: Arc::new(Mutex::new(BTreeMap::new())),
            last_text: Arc::new(Mutex::new(String::new())),
            last_img_hash: Arc::new(AtomicU64::new(0)),
            // Baseline to current OS clipboard sequence number so pre-existing clipboard
            // contents are never broadcast on startup or first connect.
            last_seq: Arc::new(AtomicU32::new(current_os_clipboard_seq())),
            #[cfg(not(windows))]
            baseline_pending: Arc::new(AtomicBool::new(true)),
        }
    }

    fn reset_baseline(&self) {
        self.last_seq
            .store(current_os_clipboard_seq(), Ordering::Release);
        #[cfg(not(windows))]
        self.baseline_pending.store(true, Ordering::Release);
    }
}

#[inline]
fn lock_unpoisoned<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Spawns a restartable async task with exponential backoff on panic (and optionally on
/// unexpected `Ok(())` exit for daemon-lifetime loops), notifying the UI via `emit`.
/// Dropping or aborting the returned `SupervisedTask` stops both the active worker and monitor.
fn spawn_supervised<Make, Fut, E>(
    name: &'static str,
    restart_on_ok: bool,
    emit: E,
    mut make_future: Make,
) -> SupervisedTask
where
    Make: FnMut() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
    E: Fn(DaemonEvent) + Send + Sync + 'static,
{
    const MAX_RAPID_RESTARTS: u32 = 5;
    const HEALTHY_UPTIME: Duration = Duration::from_secs(30);

    let active_worker: Arc<Mutex<Option<tokio::task::AbortHandle>>> = Arc::new(Mutex::new(None));
    let worker_slot = active_worker.clone();
    let monitor = tokio::spawn(async move {
        let mut rapid_restarts: u32 = 0;
        loop {
            let started = Instant::now();
            let inner = tokio::spawn(make_future());
            *lock_unpoisoned(&worker_slot) = Some(inner.abort_handle());
            let result = inner.await;
            *lock_unpoisoned(&worker_slot) = None;
            let exited_unexpectedly = match result {
                Ok(()) => restart_on_ok,
                Err(err) if err.is_cancelled() => false,
                Err(err) => {
                    tracing::error!(
                        "supervised task `{name}` panicked (attempt {}/{MAX_RAPID_RESTARTS}): {err}",
                        rapid_restarts + 1
                    );
                    true
                }
            };
            if !exited_unexpectedly {
                break;
            }
            if started.elapsed() >= HEALTHY_UPTIME {
                rapid_restarts = 0;
            }
            rapid_restarts += 1;
            if rapid_restarts > MAX_RAPID_RESTARTS {
                emit(DaemonEvent::Log(format!(
                    "后台任务「{name}」连续异常退出超过 {MAX_RAPID_RESTARTS} 次，已停止自动重启，请重连设备或查看日志。"
                )));
                break;
            }
            let backoff_ms = (250u64 << (rapid_restarts - 1)).min(4_000);
            emit(DaemonEvent::Log(format!(
                "后台任务「{name}」异常退出，将在 {backoff_ms} ms 后自动重启（第 {rapid_restarts}/{MAX_RAPID_RESTARTS} 次）。"
            )));
            tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
        }
    });
    SupervisedTask {
        active_worker,
        monitor,
    }
}

fn sanitize_updated_config(mut next: AppConfig, current: &AppConfig) -> AppConfig {
    let trimmed_name = next.device_name.trim();
    if trimmed_name.is_empty() || trimmed_name.chars().any(char::is_control) {
        next.device_name = current.device_name.clone();
    } else {
        next.device_name = trimmed_name.chars().take(64).collect();
    }
    let dir_s = next.receive_dir.to_string_lossy();
    if dir_s.trim().is_empty() || dir_s.contains('\0') || !next.receive_dir.is_absolute() {
        tracing::warn!(
            "ignoring invalid receive_dir update: {}",
            next.receive_dir.display()
        );
        next.receive_dir = current.receive_dir.clone();
    }
    // Preserve latest window positions owned by UpdateWindowPos so concurrent
    // Settings and SendFiles processes never clobber each other.
    next.settings_window_pos = current.settings_window_pos.or(next.settings_window_pos);
    next.send_window_pos = current.send_window_pos.or(next.send_window_pos);
    next
}

pub fn spawn_daemon_with_sink<F>(
    initial_config: AppConfig,
    run_startup_cleanup: bool,
    on_event: F,
    repaint: Option<(egui::Context, Arc<AtomicBool>)>,
    confirm_offer: Option<PeerConfirmOfferFn>,
) -> DaemonHandle
where
    F: Fn(&DaemonEvent) + Send + Sync + Clone + 'static,
{
    let (cmd_tx, mut cmd_rx) = tmpsc::channel::<DaemonCommand>(64);
    let (evt_tx, evt_rx) = mpsc::sync_channel::<DaemonEvent>(256);

    std::thread::Builder::new()
        .name("mi-hyperconnect-runtime".into())
        .spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .expect("tokio runtime");

            let emit = move |ev: DaemonEvent| {
                match &ev {
                    DaemonEvent::Log(s) => tracing::info!(target: "ui", "{s}"),
                    DaemonEvent::SessionState(s) => tracing::info!(target: "ui", "session_state={s}"),
                    DaemonEvent::QrStatus(s) => tracing::info!(target: "ui", "qr_status={s}"),
                    _ => {}
                }
                let incoming = matches!(&ev, DaemonEvent::IncomingOffers(offers) if !offers.is_empty());
                on_event(&ev);
                let _ = evt_tx.try_send(ev);
                if let Some((ctx, visible)) = &repaint
                    && (incoming || visible.load(Ordering::Acquire))
                {
                    ctx.request_repaint();
                }
            };

            rt.block_on(async move {
                let incoming_offers = Arc::new(IncomingOfferBroker::default());
                #[cfg(target_os = "linux")]
                let confirm_offer = if confirm_offer.is_some() { Some(incoming_offers.callback(emit.clone())) } else { None };
                let cache_dir = paths::data_dir().join("clipboard-cache");

                // Destructive startup cleanup (including shared cache pruning) MUST only run from
                // the primary daemon instance (after `single_instance::acquire_daemon()` succeeded).
                if run_startup_cleanup {
                    let prune_inbound = cache_dir.join(mi_core::clipboard::INBOUND_CACHE_SUBDIR);
                    let prune_outbound =
                        cache_dir.join(mi_core::clipboard::OUTBOUND_IMAGE_CACHE_SUBDIR);
                    let _ = tokio::task::spawn_blocking(move || {
                        mi_core::clipboard::prune_cache_dir(&prune_inbound);
                        mi_core::clipboard::prune_cache_dir(&prune_outbound);
                    })
                    .await;
                    let emit_cleanup = emit.clone();
                    let receive_dir_cleanup = initial_config.receive_dir.clone();
                    tokio::task::spawn_blocking(move || {
                        mi_core::transport::p2p_win::cleanup_stale_p2p_state();
                        mi_core::identity::account::cleanup_stale_staging_dirs();
                        mi_core::mishare::cleanup_stale_partial_files(
                            &receive_dir_cleanup,
                            Duration::from_secs(3600),
                        );
                        if let Some(legacy_dir) = paths::legacy_v1_data_dir() {
                            emit_cleanup(DaemonEvent::Log(format!(
                                "检测到旧版 v1.x 数据目录（{}）：v2.x 使用独立目录，不会自动迁移；如不再使用可手动删除。开机自启项同名 MiHyperConnectLite 会自动指向当前版本。",
                                legacy_dir.display()
                            )));
                        }
                    });
                }

                let auto_accept_flag = Arc::new(AtomicBool::new(initial_config.auto_accept_incoming));
                let cfg = Arc::new(Mutex::new(initial_config));
                let (cfg_save_tx, mut cfg_save_rx) = tmpsc::channel::<ConfigSaveMsg>(32);
                let mut cfg_save_tx = Some(cfg_save_tx);
                let cfg_writer = cfg.clone();
                let emit_cfg = emit.clone();
                let cfg_writer_handle = tokio::spawn(async move {
                    while let Some(first) = cfg_save_rx.recv().await {
                        // Coalesce bursty updates; WindowPos-only batches use AppConfig::save_window_pos
                        // so dragging or closing the GUI never overwrites a corrupt config.json.
                        let mut do_full = false;
                        let mut do_autostart = false;
                        let mut do_shell = false;
                        let mut pending_send_pos = None;
                        let mut pending_settings_pos = None;
                        let mut fold = |msg: ConfigSaveMsg| match msg {
                            ConfigSaveMsg::Full {
                                autostart_changed,
                                shell_changed,
                            } => {
                                do_full = true;
                                do_autostart |= autostart_changed;
                                do_shell |= shell_changed;
                            }
                            ConfigSaveMsg::WindowPos { is_send: true, pos } => {
                                pending_send_pos = Some(pos);
                            }
                            ConfigSaveMsg::WindowPos {
                                is_send: false,
                                pos,
                            } => {
                                pending_settings_pos = Some(pos);
                            }
                        };
                        fold(first);
                        while let Ok(msg) = cfg_save_rx.try_recv() {
                            fold(msg);
                        }
                        let save_res = if do_full {
                            let latest = lock_unpoisoned(&cfg_writer).clone();
                            tokio::task::spawn_blocking(move || {
                                let res = latest.save();
                                if do_autostart {
                                    mi_core::warn_on_err!(
                                        crate::autostart::set_enabled(latest.auto_start),
                                        "更新开机自启设置失败"
                                    );
                                }
                                if do_shell {
                                    mi_core::warn_on_err!(
                                        crate::shell_menu::set_enabled(latest.show_shell_menu),
                                        "更新右键菜单设置失败"
                                    );
                                }
                                res
                            })
                            .await
                        } else {
                            tokio::task::spawn_blocking(move || {
                                let mut res = Ok(());
                                if let Some(pos) = pending_send_pos {
                                    res = AppConfig::save_window_pos(true, pos);
                                }
                                if let Some(pos) = pending_settings_pos
                                    && let Err(e) = AppConfig::save_window_pos(false, pos)
                                    && res.is_ok()
                                {
                                    res = Err(e);
                                }
                                res
                            })
                            .await
                        };
                        match save_res {
                            Ok(Ok(())) => {}
                            Ok(Err(err)) => {
                                tracing::warn!("保存配置失败: {err:#}");
                                emit_cfg(DaemonEvent::Log(format!("保存配置失败：{err:#}")));
                            }
                            Err(err) => {
                                tracing::warn!("配置写入任务异常: {err}");
                            }
                        }
                    }
                });

                const MAX_DEVICES: usize = 64;
                const MAX_CONCURRENT_CONNECTS: usize = 4;
                const MAX_CONCURRENT_SENDS: usize = 8;
                const MANUAL_CONNECT_COOLDOWN: Duration = Duration::from_millis(500);
                const DEVICE_TTL: Duration = Duration::from_secs(120);

                let store = AccountStore::default_store();
                let mut active_account: Option<(AccountRecord, Account)> = None;
                let mut account_epoch: u64 = 1;
                let account_epoch_shared = Arc::new(AtomicU64::new(account_epoch));
                let mut sessions: BTreeMap<PeerKey, ConnectedPeer> = BTreeMap::new();
                let mut connecting: BTreeSet<PeerKey> = BTreeSet::new();
                let mut active_connect_aborts: BTreeMap<PeerKey, tokio::task::AbortHandle> =
                    BTreeMap::new();
                let mut active_send_aborts: Vec<tokio::task::AbortHandle> = Vec::new();
                let mut last_manual_connect: Option<Instant> = None;
                let mut connect_backoff: BTreeMap<PeerKey, (u32, Instant)> = BTreeMap::new();
                let mut devices_by_instance: BTreeMap<String, DeviceEndpoint> = BTreeMap::new();
                let mut device_last_seen: BTreeMap<String, Instant> = BTreeMap::new();
                let mut qr_abort: Option<tokio::task::JoinHandle<()>> = None;
                let mut service_running = false;

                let cb_state = SharedClipboardState::new(cache_dir);
                let cb_state_w = cb_state.clone();
                let cfg_w = cfg.clone();
                let epoch_w = account_epoch_shared.clone();
                let emit_w = emit.clone();
                let mut cb_watcher = spawn_supervised(
                    "central-clipboard-watcher",
                    true,
                    emit.clone(),
                    move || {
                        central_clipboard_watcher_loop(
                            cb_state_w.clone(),
                            cfg_w.clone(),
                            epoch_w.clone(),
                            emit_w.clone(),
                        )
                    },
                );

                let (connect_done_tx, mut connect_done_rx) =
                    tmpsc::channel::<(u64, PeerKey, DeviceEndpoint, Result<Session, String>)>(16);

                let (mut mdns_watcher, mut mdns_rx) = MdnsWatcher::start();
                let mut net_check_tick = tokio::time::interval(Duration::from_secs(3));
                net_check_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                let mut reconnect_tick = tokio::time::interval(Duration::from_secs(2));
                reconnect_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

                // Load saved account if present.
                match store.load_active().await {
                    Ok(Some((rec, acc))) => {
                        emit(DaemonEvent::Log(format!(
                            "已加载本机账号：{} ({})",
                            rec.display_name(),
                            rec.profile.label()
                        )));
                        emit(DaemonEvent::AccountUpdated(Some(rec.clone())));
                        let uid = rec.user_id.clone();
                        let rid = rec.id.clone();
                        let profile_epoch = account_epoch;
                        let profile_epoch_check = account_epoch_shared.clone();
                        let store_bg = store.clone();
                        let emit_bg = emit.clone();
                        tokio::spawn(async move {
                            if let Ok(profile) =
                                fetch_user_profile(&uid, &paths::icons_cache_dir()).await
                            {
                                if profile_epoch_check.load(Ordering::Acquire) != profile_epoch {
                                    return;
                                }
                                mi_core::warn_on_err!(
                                    store_bg.update_profile(
                                        &rid,
                                        profile.nickname.clone(),
                                        profile.avatar_path.clone(),
                                    ),
                                    "更新本机账号资料失败"
                                );
                                if profile_epoch_check.load(Ordering::Acquire) != profile_epoch {
                                    return;
                                }
                                if let Ok(Some(updated)) = store_bg.get(&rid) {
                                    emit_bg(DaemonEvent::AccountUpdated(Some(updated)));
                                }
                            }
                        });
                        active_account = Some((rec, acc));
                    }
                    Ok(None) => emit(DaemonEvent::AccountUpdated(None)),
                    Err(e) => {
                        emit(DaemonEvent::Log(format!("读取本机账号失败：{e:#}")));
                        emit(DaemonEvent::AccountUpdated(None));
                    }
                }

                let (login_done_tx, mut login_done_rx) =
                    tmpsc::channel::<(u64, AccountRecord, Account)>(4);

                let broadcast_devices =
                    |map: &BTreeMap<String, DeviceEndpoint>, emit_fn: &dyn Fn(DaemonEvent)| {
                        let mut dedup: BTreeMap<PeerKey, DeviceEndpoint> = BTreeMap::new();
                        for ep in map.values() {
                            dedup.entry((ep.ip, ep.port)).or_insert_with(|| ep.clone());
                        }
                        emit_fn(DaemonEvent::DevicesUpdated(dedup.into_values().collect()));
                    };

                let broadcast_connected =
                    |pool: &BTreeMap<PeerKey, ConnectedPeer>, emit_fn: &dyn Fn(DaemonEvent)| {
                        let keys: Vec<PeerKey> = pool.keys().copied().collect();
                        emit_fn(DaemonEvent::ConnectedPeersUpdated(keys));
                        if pool.is_empty() {
                            emit_fn(DaemonEvent::SessionState(
                                "后台服务运行中，正在监听附近设备…".into(),
                            ));
                        } else if let Some(first) = pool.values().next()
                            && pool.len() == 1
                        {
                            let ep = &first.endpoint;
                            emit_fn(DaemonEvent::SessionState(format!(
                                "已连接：{} ({})",
                                ep.name, ep.ip
                            )));
                        } else {
                            let names: Vec<String> = pool
                                .values()
                                .map(|p| p.endpoint.name.clone())
                                .collect();
                            emit_fn(DaemonEvent::SessionState(format!(
                                "已同时连接 {} 台设备：{}",
                                pool.len(),
                                names.join("、")
                            )));
                        }
                    };

                let schedule_connect = |epoch: u64,
                                        ep: DeviceEndpoint,
                                        acc: &Account,
                                        cfg_arc: &Arc<Mutex<AppConfig>>,
                                        sessions_ref: &BTreeMap<PeerKey, ConnectedPeer>,
                                        connecting_ref: &mut BTreeSet<PeerKey>,
                                        connect_aborts_ref: &mut BTreeMap<PeerKey, tokio::task::AbortHandle>,
                                        backoff_ref: &BTreeMap<PeerKey, (u32, Instant)>,
                                        done_tx: &tmpsc::Sender<(u64, PeerKey, DeviceEndpoint, Result<Session, String>)>,
                                        force: bool| {
                    let key = (ep.ip, ep.port);
                    // Ignore the temporary Wi-Fi Direct SoftAP subnet (192.168.49.0/24) so
                    // we do not open a duplicate LAN session while a secondary P2P transfer runs.
                    if ep.ip.octets()[..3] == [192, 168, 49] {
                        return;
                    }
                    if !force && connecting_ref.len() >= MAX_CONCURRENT_CONNECTS {
                        return;
                    }
                    if !force {
                        if sessions_ref.contains_key(&key) || connecting_ref.contains(&key) {
                            return;
                        }
                        if let Some((_, retry_after)) = backoff_ref.get(&key)
                            && Instant::now() < *retry_after
                        {
                            return;
                        }
                    } else if connecting_ref.contains(&key) {
                        return;
                    }
                    connecting_ref.insert(key);
                    let acc_c = acc.clone();
                    let dev_name = lock_unpoisoned(cfg_arc).device_name.clone();
                    let tx_c = done_tx.clone();
                    let handle = tokio::spawn(async move {
                        let (ep, res) = connect_with_p2p(&acc_c, ep, dev_name).await;
                        let _ = tx_c.send((epoch, key, ep, res)).await;
                    });
                    connect_aborts_ref.insert(key, handle.abort_handle());
                };

                loop {
                    // Reap disconnected sessions cleanly without stalling other live peers.
                    let mut dropped_keys = Vec::new();
                    for (&key, peer) in &mut sessions {
                        let mut disconnected = None;
                        while let Ok(ev) = peer.events.try_recv() {
                            if let SessionEvent::Disconnected(reason) = ev {
                                disconnected = Some(reason);
                            }
                        }
                        if disconnected.is_none() && peer.receive_task.is_finished() {
                            tracing::warn!(
                                "receive worker exited unexpectedly for {} ({}:{})",
                                peer.endpoint.name, key.0, key.1
                            );
                            disconnected = Some("receive worker exited".into());
                        }
                        if disconnected.is_none() && peer.session.is_closed() {
                            disconnected = Some("session closed".into());
                        }
                        if let Some(reason) = disconnected {
                            dropped_keys.push((key, peer.endpoint.name.clone(), reason));
                        }
                    }
                    if !dropped_keys.is_empty() {
                        for (key, name, reason) in dropped_keys {
                            if let Some(peer) = sessions.remove(&key) {
                                let _ = peer.abort_workers();
                            }
                            lock_unpoisoned(&cb_state.peers).remove(&key);
                            tracing::warn!("peer disconnected: {name} ({}:{}): {reason}", key.0, key.1);
                            emit(DaemonEvent::Log(format!("设备 {name} 已断开：{reason}")));
                        }
                        broadcast_connected(&sessions, &emit);
                        mdns_watcher.refresh();
                    }

                    tokio::select! {
                        Some((epoch, key, ep, res)) = connect_done_rx.recv() => {
                            connecting.remove(&key);
                            active_connect_aborts.remove(&key);
                            if epoch != account_epoch || active_account.is_none() {
                                if let Ok(stale_sess) = res {
                                    tokio::spawn(async move { let _ = stale_sess.close().await; });
                                }
                                continue;
                            }
                            match res {
                                Ok(sess) => {
                                    connect_backoff.remove(&key);
                                    if let Some(old) = sessions.remove(&key) {
                                        let old_sess = old.abort_workers();
                                        lock_unpoisoned(&cb_state.peers).remove(&key);
                                        tokio::spawn(async move { let _ = old_sess.close().await; });
                                    }
                                    let events = sess.events();
                                    let dev_name = lock_unpoisoned(&cfg).device_name.clone();
                                    let (receive_task, clipboard_task) = spawn_peer_workers(
                                        key,
                                        &sess,
                                        ep.name.clone(),
                                        dev_name,
                                        cfg.clone(),
                                        auto_accept_flag.clone(),
                                        account_epoch_shared.clone(),
                                        cb_state.clone(),
                                        confirm_offer.clone(),
                                        emit.clone(),
                                    );
                                    emit(DaemonEvent::Log(format!(
                                        "Lyra 会话建立成功：{} ({})",
                                        ep.name, ep.ip
                                    )));
                                    sessions.insert(
                                        key,
                                        ConnectedPeer {
                                            endpoint: ep,
                                            session: sess,
                                            events,
                                            receive_task,
                                            clipboard_task,
                                        },
                                    );
                                    broadcast_connected(&sessions, &emit);
                                }
                                Err(err) => {
                                    let attempts = connect_backoff.get(&key).map(|(n, _)| *n + 1).unwrap_or(1);
                                    let wait_secs = (1u64 << attempts.min(4)).min(15);
                                    connect_backoff.insert(key, (attempts, Instant::now() + Duration::from_secs(wait_secs)));
                                    tracing::warn!("connect {} ({}:{}) failed (retry in {wait_secs}s): {err}", ep.name, key.0, key.1);
                                    if sessions.is_empty() {
                                        emit(DaemonEvent::SessionState(format!(
                                            "等待设备重连（{wait_secs}s 后重试：{err}）"
                                        )));
                                    }
                                }
                            }
                        }
                        Some((qr_epoch, rec, acc)) = login_done_rx.recv() => {
                            if qr_epoch != account_epoch {
                                tracing::info!("ignoring stale QR login completion from prior epoch");
                                continue;
                            }
                            account_epoch = account_epoch.wrapping_add(1);
                            account_epoch_shared.store(account_epoch, Ordering::Release);
                            for (_, h) in std::mem::take(&mut active_connect_aborts) {
                                h.abort();
                            }
                            let mut aborted_sends = 0usize;
                            for h in active_send_aborts.drain(..) {
                                h.abort();
                                aborted_sends += 1;
                            }
                            if aborted_sends > 0 {
                                emit_send_terminal(
                                    &emit,
                                    &cfg,
                                    "发送",
                                    "已中止",
                                    "账号已切换，发送已中止",
                                    false,
                                );
                            }
                            let old_keys: Vec<PeerKey> = sessions.keys().copied().collect();
                            for k in old_keys {
                                if let Some(peer) = sessions.remove(&k) {
                                    let s = peer.abort_workers();
                                    tokio::spawn(async move { let _ = s.close().await; });
                                }
                            }
                            lock_unpoisoned(&cb_state.peers).clear();
                            *lock_unpoisoned(&cb_state.last_text) = String::new();
                            cb_state.last_img_hash.store(0, Ordering::Release);
                            cb_state.reset_baseline();
                            connecting.clear();
                            emit(DaemonEvent::AccountUpdated(Some(rec.clone())));
                            emit(DaemonEvent::QrStatus("登录成功，设备证书已签发。".into()));
                            emit(DaemonEvent::Log(format!(
                                "账号已登录：{} ({})",
                                rec.display_name(),
                                acc.short_id()
                            )));
                            active_account = Some((rec, acc.clone()));
                            connect_backoff.clear();
                            mdns_watcher.refresh();
                            if service_running {
                                let unique: BTreeMap<PeerKey, DeviceEndpoint> = devices_by_instance
                                    .values()
                                    .map(|e| ((e.ip, e.port), e.clone()))
                                    .collect();
                                for ep in unique.into_values() {
                                    schedule_connect(account_epoch, ep, &acc, &cfg, &sessions, &mut connecting, &mut active_connect_aborts, &connect_backoff, &connect_done_tx, false);
                                }
                            }
                        }
                        Some(mdns_ev) = mdns_rx.recv() => {
                            match mdns_ev {
                                MdnsEvent::Upsert(ep) => {
                                    if ep.ip.octets()[..3] == [192, 168, 49] {
                                        tracing::debug!(
                                            "ignoring temporary P2P subnet mDNS endpoint: {} ({}:{})",
                                            ep.name, ep.ip, ep.port
                                        );
                                        continue;
                                    }
                                    let is_new = !devices_by_instance.contains_key(&ep.instance);
                                    let key = (ep.ip, ep.port);
                                    if is_new && devices_by_instance.len() >= MAX_DEVICES {
                                        let oldest = device_last_seen
                                            .iter()
                                            .filter(|(inst, _)| {
                                                devices_by_instance
                                                    .get(*inst)
                                                    .is_none_or(|d| !sessions.contains_key(&(d.ip, d.port)))
                                            })
                                            .min_by_key(|(_, seen)| *seen)
                                            .map(|(inst, _)| inst.clone());
                                        if let Some(evict) = oldest {
                                            devices_by_instance.remove(&evict);
                                            device_last_seen.remove(&evict);
                                        } else {
                                            continue;
                                        }
                                    }
                                    if is_new {
                                        tracing::info!(
                                            "mDNS instant device discovered: {} ({}:{}) via {}",
                                            ep.name, ep.ip, ep.port, ep.local_ip
                                        );
                                        emit(DaemonEvent::Log(format!(
                                            "发现设备：{} ({})",
                                            ep.name, ep.ip
                                        )));
                                        connect_backoff.remove(&key);
                                    }
                                    device_last_seen.insert(ep.instance.clone(), Instant::now());
                                    devices_by_instance.insert(ep.instance.clone(), ep.clone());
                                    broadcast_devices(&devices_by_instance, &emit);
                                    if service_running
                                        && let Some((_, acc)) = &active_account
                                    {
                                        schedule_connect(account_epoch, ep, acc, &cfg, &sessions, &mut connecting, &mut active_connect_aborts, &connect_backoff, &connect_done_tx, false);
                                    }
                                }
                                MdnsEvent::Removed { instance } => {
                                    if let Some(removed) = devices_by_instance.remove(&instance) {
                                        let key = (removed.ip, removed.port);
                                        let is_connected = sessions
                                            .get(&key)
                                            .is_some_and(|p| !p.session.is_closed());
                                        if is_connected {
                                            tracing::debug!(
                                                "ignoring transient mDNS goodbye for active peer {} ({})",
                                                removed.name, removed.ip
                                            );
                                            devices_by_instance.insert(instance, removed);
                                        } else {
                                            tracing::info!(
                                                "mDNS device removed: {} ({})",
                                                removed.name, removed.ip
                                            );
                                            emit(DaemonEvent::Log(format!(
                                                "设备已离开局域网：{}",
                                                removed.name
                                            )));
                                            device_last_seen.remove(&instance);
                                            connect_backoff.remove(&key);
                                            broadcast_devices(&devices_by_instance, &emit);
                                        }
                                    }
                                }
                                MdnsEvent::NetworkChanged(new_ips) => {
                                    let p2p_busy = mi_core::transport::p2p_win::is_p2p_busy();
                                    let has_direct = sessions.values().any(|p| {
                                        p.session.link_kind() == Some(mi_core::session::LinkKind::Direct)
                                    });
                                    if p2p_busy || has_direct {
                                        emit(DaemonEvent::Log(format!(
                                            "检测到网络变更：{new_ips:?}（P2P 直连传输中，保留当前会话与设备列表）"
                                        )));
                                    } else {
                                        emit(DaemonEvent::Log(format!(
                                            "检测到网络变更：{new_ips:?}，已立即重置发现通道"
                                        )));
                                        devices_by_instance.clear();
                                        device_last_seen.clear();
                                        connect_backoff.clear();
                                        broadcast_devices(&devices_by_instance, &emit);
                                    }
                                    let stale: Vec<PeerKey> = sessions
                                        .iter()
                                        .filter(|(_, p)| {
                                            !new_ips.contains(&p.endpoint.local_ip)
                                                && !p2p_busy
                                                && p.session.link_kind() != Some(mi_core::session::LinkKind::Direct)
                                        })
                                        .map(|(&k, _)| k)
                                        .collect();
                                    for key in stale {
                                        if let Some(peer) = sessions.remove(&key) {
                                            let s = peer.abort_workers();
                                            lock_unpoisoned(&cb_state.peers).remove(&key);
                                            tokio::spawn(async move { let _ = s.close().await; });
                                        }
                                    }
                                    if sessions.is_empty() {
                                        emit(DaemonEvent::ConnectedPeersUpdated(Vec::new()));
                                        emit(DaemonEvent::SessionState(
                                            "网络已切换，正在重新搜索设备…".into(),
                                        ));
                                    } else {
                                        broadcast_connected(&sessions, &emit);
                                    }
                                }
                            }
                        }
                        _ = net_check_tick.tick() => {
                            if cb_watcher.is_finished() {
                                tracing::error!("central clipboard watcher exited unexpectedly; restarting");
                                emit(DaemonEvent::Log("剪贴板监听任务已停止，正在重新拉起。".into()));
                                let cb_state_w = cb_state.clone();
                                let cfg_w = cfg.clone();
                                let epoch_w = account_epoch_shared.clone();
                                let emit_w = emit.clone();
                                cb_watcher = spawn_supervised(
                                    "central-clipboard-watcher",
                                    true,
                                    emit.clone(),
                                    move || {
                                        central_clipboard_watcher_loop(
                                            cb_state_w.clone(),
                                            cfg_w.clone(),
                                            epoch_w.clone(),
                                            emit_w.clone(),
                                        )
                                    },
                                );
                            }
                            active_send_aborts.retain(|h| !h.is_finished());
                            let now = Instant::now();
                            let stale_instances: Vec<String> = device_last_seen
                                .iter()
                                .filter(|(inst, seen)| {
                                    now.saturating_duration_since(**seen) >= DEVICE_TTL
                                        && devices_by_instance
                                            .get(*inst)
                                            .is_none_or(|ep| !sessions.contains_key(&(ep.ip, ep.port)))
                                })
                                .map(|(inst, _)| inst.clone())
                                .collect();
                            if !stale_instances.is_empty() {
                                for inst in stale_instances {
                                    if let Some(ep) = devices_by_instance.remove(&inst) {
                                        connect_backoff.remove(&(ep.ip, ep.port));
                                    }
                                    device_last_seen.remove(&inst);
                                }
                                broadcast_devices(&devices_by_instance, &emit);
                            }
                            let changed = mdns_watcher.sync_interfaces(false);
                            if !changed && service_running && devices_by_instance.is_empty() {
                                static EMPTY_COUNTER: AtomicU32 = AtomicU32::new(0);
                                let n = EMPTY_COUNTER.fetch_add(1, Ordering::Relaxed);
                                if n % 4 == 3 {
                                    mdns_watcher.refresh();
                                }
                            }
                        }
                        _ = reconnect_tick.tick(), if service_running => {
                            if let Some((_, acc)) = &active_account {
                                let unique: BTreeMap<PeerKey, DeviceEndpoint> = devices_by_instance
                                    .values()
                                    .map(|e| ((e.ip, e.port), e.clone()))
                                    .collect();
                                for ep in unique.into_values() {
                                    schedule_connect(account_epoch, ep, acc, &cfg, &sessions, &mut connecting, &mut active_connect_aborts, &connect_backoff, &connect_done_tx, false);
                                }
                            }
                        }
                        Some(cmd) = cmd_rx.recv() => {
                            match cmd {
                                DaemonCommand::StartQrLogin => {
                                    if let Some(h) = qr_abort.take() {
                                        h.abort();
                                    }
                                    let qr_epoch = account_epoch;
                                    let epoch_check_q = account_epoch_shared.clone();
                                    let emit_q = emit.clone();
                                    let store_q = store.clone();
                                    let done_tx = login_done_tx.clone();
                                    qr_abort = Some(tokio::spawn(async move {
                                        emit_q(DaemonEvent::QrStatus("正在向小米账号服务申请二维码…".into()));
                                        let mut staging = match store_q.new_staging_guard() {
                                            Ok(d) => d,
                                            Err(e) => {
                                                emit_q(DaemonEvent::QrStatus(format!("创建临时目录失败：{e:#}")));
                                                return;
                                            }
                                        };
                                        let qr = match QrLogin::begin_with_options(staging.path(), "miconnect", ServiceRegion::Cn, "zh_CN").await {
                                            Ok(q) => q,
                                            Err(e) => {
                                                emit_q(DaemonEvent::QrStatus(format!("获取二维码失败：{e:#}")));
                                                return;
                                            }
                                        };
                                        emit_q(DaemonEvent::QrReady { png_bytes: qr.qr_bytes.clone() });
                                        emit_q(DaemonEvent::QrStatus("请使用小米手机/平板扫码并在设备上确认".into()));
                                        match qr.wait().await {
                                            Ok(creds) => {
                                                emit_q(DaemonEvent::QrStatus("已扫码，正在签发本机设备证书…".into()));
                                                let epoch_for_commit = epoch_check_q.clone();
                                                match store_q
                                                    .complete_login_if(
                                                        staging.path(),
                                                        &creds,
                                                        DeviceProfile::Pc,
                                                        || epoch_for_commit.load(Ordering::Acquire) == qr_epoch,
                                                    )
                                                    .await
                                                {
                                                    Ok(Some((mut rec, acc))) => {
                                                        staging.disarm();
                                                        if epoch_check_q.load(Ordering::Acquire) != qr_epoch {
                                                            return;
                                                        }
                                                        if let Ok(profile) = fetch_user_profile(&rec.user_id, &paths::icons_cache_dir()).await {
                                                            if epoch_check_q.load(Ordering::Acquire) != qr_epoch {
                                                                return;
                                                            }
                                                            mi_core::warn_on_err!(
                                                                store_q.update_profile(&rec.id, profile.nickname.clone(), profile.avatar_path.clone()),
                                                                "保存扫码账号资料失败"
                                                            );
                                                            if !profile.nickname.is_empty() {
                                                                rec.label = profile.nickname;
                                                            }
                                                            if profile.avatar_path.is_some() {
                                                                rec.avatar_path = profile.avatar_path;
                                                            }
                                                        }
                                                        if epoch_check_q.load(Ordering::Acquire) != qr_epoch {
                                                            return;
                                                        }
                                                        let _ = done_tx.send((qr_epoch, rec, acc)).await;
                                                    }
                                                    Ok(None) => {
                                                        tracing::info!(
                                                            "aborted stale QR login commit before writing credentials"
                                                        );
                                                    }
                                                    Err(e) => emit_q(DaemonEvent::QrStatus(format!("签发设备证书失败：{e:#}"))),
                                                }
                                            }
                                            Err(e) => emit_q(DaemonEvent::QrStatus(format!("扫码登录未完成：{e:#}"))),
                                        }
                                    }));
                                }
                                DaemonCommand::CancelQrLogin => {
                                    if let Some(h) = qr_abort.take() {
                                        h.abort();
                                    }
                                    emit(DaemonEvent::QrStatus("已取消扫码登录。".into()));
                                }
                                DaemonCommand::RespondIncomingOffer { offer_id, accept } => {
                                    incoming_offers.respond(offer_id, accept, &emit);
                                }
                                DaemonCommand::Logout => {
                                    incoming_offers.clear(&emit);
                                    account_epoch = account_epoch.wrapping_add(1);
                                    account_epoch_shared.store(account_epoch, Ordering::Release);
                                    if let Some(h) = qr_abort.take() {
                                        h.abort();
                                    }
                                    for (_, h) in std::mem::take(&mut active_connect_aborts) {
                                        h.abort();
                                    }
                                    let mut aborted_sends = 0usize;
                                    for h in active_send_aborts.drain(..) {
                                        h.abort();
                                        aborted_sends += 1;
                                    }
                                    if aborted_sends > 0 {
                                        emit_send_terminal(
                                            &emit,
                                            &cfg,
                                            "发送",
                                            "已中止",
                                            "已退出账号，发送已中止",
                                            false,
                                        );
                                    }
                                    let keys: Vec<PeerKey> = sessions.keys().copied().collect();
                                    for key in keys {
                                        if let Some(peer) = sessions.remove(&key) {
                                            let s = peer.abort_workers();
                                            let _ = s.close().await;
                                        }
                                    }
                                    lock_unpoisoned(&cb_state.peers).clear();
                                    *lock_unpoisoned(&cb_state.last_text) = String::new();
                                    cb_state.last_img_hash.store(0, Ordering::Release);
                                    cb_state.reset_baseline();
                                    connecting.clear();
                                    connect_backoff.clear();
                                    if let Some((rec, _)) = active_account.take() {
                                        mi_core::warn_on_err!(store.remove(&rec.id), "删除本机账号凭证失败");
                                    }
                                    emit(DaemonEvent::AccountUpdated(None));
                                    emit(DaemonEvent::ConnectedPeersUpdated(Vec::new()));
                                    emit(DaemonEvent::SessionState("未登录".into()));
                                    emit(DaemonEvent::Log("已退出当前小米账号并清理本机证书。".into()));
                                }
                                DaemonCommand::RefreshDevices => {
                                    emit(DaemonEvent::Log("正在刷新局域网小米设备…".into()));
                                    mdns_watcher.sync_interfaces(false);
                                    mdns_watcher.refresh();
                                    connect_backoff.clear();
                                    if devices_by_instance.is_empty() {
                                        let found = discovery::discover_all(Duration::from_millis(1800)).await.unwrap_or_default();
                                        let now = Instant::now();
                                        for ep in found {
                                            if ep.ip.octets()[..3] == [192, 168, 49] {
                                                continue;
                                            }
                                            if !devices_by_instance.contains_key(&ep.instance)
                                                && devices_by_instance.len() >= MAX_DEVICES
                                            {
                                                break;
                                            }
                                            device_last_seen.insert(ep.instance.clone(), now);
                                            devices_by_instance.insert(ep.instance.clone(), ep);
                                        }
                                    }
                                    broadcast_devices(&devices_by_instance, &emit);
                                    if service_running
                                        && let Some((_, acc)) = &active_account
                                    {
                                        let unique: BTreeMap<PeerKey, DeviceEndpoint> = devices_by_instance
                                            .values()
                                            .map(|e| ((e.ip, e.port), e.clone()))
                                            .collect();
                                        for ep in unique.into_values() {
                                            schedule_connect(account_epoch, ep, acc, &cfg, &sessions, &mut connecting, &mut active_connect_aborts, &connect_backoff, &connect_done_tx, false);
                                        }
                                    }
                                    emit(DaemonEvent::Log(format!(
                                        "当前已发现 {} 台局域网设备，已连接 {} 台。",
                                        devices_by_instance.len(),
                                        sessions.len()
                                    )));
                                }
                                DaemonCommand::ConnectDevice(ep) => {
                                    let Some((_, acc)) = &active_account else {
                                        emit(DaemonEvent::SessionState("请先登录小米账号".into()));
                                        continue;
                                    };
                                    let now = Instant::now();
                                    let cooldown_active = last_manual_connect
                                        .is_some_and(|t| now.saturating_duration_since(t) < MANUAL_CONNECT_COOLDOWN);
                                    if cooldown_active || connecting.len() >= MAX_CONCURRENT_CONNECTS {
                                        emit(DaemonEvent::Log("当前连接请求较多，请稍后再试。".into()));
                                        continue;
                                    }
                                    last_manual_connect = Some(now);
                                    let key = (ep.ip, ep.port);
                                    connect_backoff.remove(&key);
                                    emit(DaemonEvent::Log(format!("正在连接 {} ({})…", ep.name, ep.ip)));
                                    schedule_connect(account_epoch, ep, acc, &cfg, &sessions, &mut connecting, &mut active_connect_aborts, &connect_backoff, &connect_done_tx, true);
                                }
                                DaemonCommand::SendFiles(ep, raw_paths) => {
                                    let Some((_, acc)) = active_account.clone() else {
                                        emit(DaemonEvent::Log("发送失败：请先登录小米账号。".into()));
                                        emit_send_terminal(
                                            &emit,
                                            &cfg,
                                            "发送",
                                            "发送失败",
                                            "请先登录小米账号",
                                            lock_unpoisoned(&cfg).show_transfer_popup,
                                        );
                                        continue;
                                    };
                                    active_send_aborts.retain(|h| !h.is_finished());
                                    if active_send_aborts.len() >= MAX_CONCURRENT_SENDS {
                                        emit(DaemonEvent::Log("发送任务已达上限，请等待当前任务完成。".into()));
                                        emit_send_terminal(
                                            &emit,
                                            &cfg,
                                            "发送",
                                            "任务过多",
                                            "当前并行发送任务已达上限",
                                            lock_unpoisoned(&cfg).show_transfer_popup,
                                        );
                                        continue;
                                    }
                                    let send_epoch = account_epoch;
                                    let epoch_check = account_epoch_shared.clone();
                                    let key = (ep.ip, ep.port);
                                    let cached_live = sessions
                                        .get(&key)
                                        .filter(|p| !p.session.is_closed())
                                        .map(|p| p.session.clone());
                                    let device_name = lock_unpoisoned(&cfg).device_name.clone();
                                    let cfg_s = cfg.clone();
                                    let emit_s = emit.clone();
                                    let send_handle = tokio::spawn(async move {
                                        let dir_label = format!("发送 → {}", ep.name);
                                        let files = tokio::task::spawn_blocking(move || expand_send_paths(raw_paths))
                                            .await
                                            .unwrap_or_default();
                                        if epoch_check.load(Ordering::Acquire) != send_epoch {
                                            emit_send_terminal(
                                                &emit_s,
                                                &cfg_s,
                                                &dir_label,
                                                "已中止",
                                                "账号已切换或已退出，发送已中止",
                                                false,
                                            );
                                            return;
                                        }
                                        if files.is_empty() {
                                            emit_s(DaemonEvent::Log("发送失败：未找到可发送的常规文件。".into()));
                                            emit_send_terminal(
                                                &emit_s,
                                                &cfg_s,
                                                "发送",
                                                "无有效文件",
                                                "所选路径为空或不包含常规文件",
                                                lock_unpoisoned(&cfg_s).show_transfer_popup,
                                            );
                                            return;
                                        }
                                        let show_popup = lock_unpoisoned(&cfg_s).show_transfer_popup;
                                        let first_name = files
                                            .first()
                                            .and_then(|p| p.file_name())
                                            .map(|n| n.to_string_lossy().into_owned())
                                            .unwrap_or_else(|| "文件".into());
                                        emit_s(DaemonEvent::TransferUpdated(Some(TransferSnapshot {
                                            direction: dir_label.clone(),
                                            filename: first_name.clone(),
                                            transferred: 0,
                                            total: 1,
                                            status: format!("正在准备发送（共 {} 个文件）…", files.len()),
                                            done: false,
                                            failed: false,
                                            show_popup,
                                        })));
                                        let (sess, owns_session) = match cached_live {
                                            Some(s) => (s, false),
                                            None => match connect_with_p2p(&acc, ep.clone(), device_name.clone()).await.1 {
                                                Ok(s) => {
                                                    if epoch_check.load(Ordering::Acquire) != send_epoch {
                                                        let _ = s.close().await;
                                                        emit_send_terminal(
                                                            &emit_s,
                                                            &cfg_s,
                                                            &dir_label,
                                                            &first_name,
                                                            "账号已切换或已退出，发送已中止",
                                                            false,
                                                        );
                                                        return;
                                                    }
                                                    (s, true)
                                                }
                                                Err(e) => {
                                                    if epoch_check.load(Ordering::Acquire) != send_epoch {
                                                        emit_send_terminal(
                                                            &emit_s,
                                                            &cfg_s,
                                                            &dir_label,
                                                            &first_name,
                                                            "账号已切换或已退出，发送已中止",
                                                            false,
                                                        );
                                                        return;
                                                    }
                                                    let msg = format!("发送建连失败：{e}");
                                                    tracing::error!("{msg}");
                                                    emit_s(DaemonEvent::Log(msg.clone()));
                                                    emit_send_terminal(
                                                        &emit_s,
                                                        &cfg_s,
                                                        &dir_label,
                                                        &first_name,
                                                        &msg,
                                                        lock_unpoisoned(&cfg_s).show_transfer_popup,
                                                    );
                                                    return;
                                                }
                                            }
                                        };
                                        let dir_c = dir_label.clone();
                                        let ep_c = epoch_check.clone();
                                        let send_once = |target_sess: Session, target_files: Vec<PathBuf>, owned_sess: Option<Session>| {
                                            let dname = device_name.clone();
                                            let em = emit_s.clone();
                                            let cf = cfg_s.clone();
                                            let dl = dir_c.clone();
                                            let ec = ep_c.clone();
                                            async move {
                                                let mishare = MiShare::new(target_sess, dname);
                                                let mut task_guard = SendCancelGuard {
                                                    task: mishare.send_files(target_files),
                                                    owned_session: owned_sess,
                                                };
                                                let mut events = task_guard.task.subscribe();
                                                let mut failed_err = None;
                                                loop {
                                                    if ec.load(Ordering::Acquire) != send_epoch {
                                                        task_guard.task.cancel();
                                                        break;
                                                    }
                                                    match events.recv().await {
                                                        Ok(ev) => {
                                                            if let TransferEvent::Failed(ref err) = ev {
                                                                failed_err = Some(err.clone());
                                                            } else {
                                                                let sp = lock_unpoisoned(&cf).show_transfer_popup;
                                                                em(DaemonEvent::TransferUpdated(Some(map_transfer_event(&dl, &ev, sp))));
                                                            }
                                                        }
                                                        Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                                                            tracing::warn!("MiShare send events lagged by {skipped} messages; continuing");
                                                            continue;
                                                        }
                                                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                                                    }
                                                }
                                                let owned = task_guard.take_owned_session();
                                                (failed_err, owned)
                                            }
                                        };
                                        let owned_initial = if owns_session { Some(sess.clone()) } else { None };
                                        let (mut err, closed_initial) = send_once(sess, files.clone(), owned_initial).await;
                                        if let Some(s) = closed_initial {
                                            let _ = s.close().await;
                                        }
                                        if epoch_check.load(Ordering::Acquire) != send_epoch {
                                            emit_send_terminal(
                                                &emit_s,
                                                &cfg_s,
                                                &dir_label,
                                                &first_name,
                                                "账号已切换或已退出，发送已中止",
                                                false,
                                            );
                                            return;
                                        }
                                        if !owns_session && let Some(ref first_err) = err {
                                            tracing::warn!("send on cached session failed ({first_err}); retrying on fresh session");
                                            if let Ok(fresh) = connect_with_p2p(&acc, ep.clone(), device_name.clone()).await.1 {
                                                if epoch_check.load(Ordering::Acquire) != send_epoch {
                                                    let _ = fresh.close().await;
                                                    emit_send_terminal(
                                                        &emit_s,
                                                        &cfg_s,
                                                        &dir_label,
                                                        &first_name,
                                                        "账号已切换或已退出，发送已中止",
                                                        false,
                                                    );
                                                    return;
                                                }
                                                let (retry_err, retry_owned) = send_once(fresh.clone(), files, Some(fresh)).await;
                                                err = retry_err;
                                                if let Some(s) = retry_owned {
                                                    let _ = s.close().await;
                                                }
                                            }
                                        }
                                        if epoch_check.load(Ordering::Acquire) != send_epoch {
                                            emit_send_terminal(
                                                &emit_s,
                                                &cfg_s,
                                                &dir_label,
                                                &first_name,
                                                "账号已切换或已退出，发送已中止",
                                                false,
                                            );
                                            return;
                                        }
                                        if let Some(err_msg) = err {
                                            tracing::error!("MiShare send failed: {err_msg}");
                                            emit_s(DaemonEvent::Log(format!("发送失败：{err_msg}")));
                                            emit_send_terminal(
                                                &emit_s,
                                                &cfg_s,
                                                &dir_label,
                                                &first_name,
                                                &err_msg,
                                                lock_unpoisoned(&cfg_s).show_transfer_popup,
                                            );
                                        }
                                    });
                                    active_send_aborts.push(send_handle.abort_handle());
                                }
                                DaemonCommand::UpdateConfig(new_cfg) => {
                                    let (autostart_changed, shell_changed, re_enabled_sync, sync_changed, sync_enabled) = {
                                        let mut g = lock_unpoisoned(&cfg);
                                        let prev_sync = g.clipboard_sync_enabled;
                                        let clean = sanitize_updated_config(new_cfg, &g);
                                        let a = g.auto_start != clean.auto_start;
                                        let s = g.show_shell_menu != clean.show_shell_menu;
                                        let re_sync = should_baseline_on_sync_enable(
                                            prev_sync,
                                            clean.clipboard_sync_enabled,
                                        );
                                        auto_accept_flag.store(
                                            clean.auto_accept_incoming,
                                            Ordering::Release,
                                        );
                                        let sync_enabled = clean.clipboard_sync_enabled;
                                        *g = clean;
                                        (a, s, re_sync, prev_sync != sync_enabled, sync_enabled)
                                    };
                                    if re_enabled_sync {
                                        cb_state.reset_baseline();
                                    }
                                    if sync_changed {
                                        let peers: Vec<_> = lock_unpoisoned(&cb_state.peers).values()
                                            .map(|(_, _, cb)| cb.clone()).collect();
                                        for cb in peers {
                                            mi_core::warn_on_err!(cb.set_enabled(sync_enabled).await, "更新剪贴板协议状态失败");
                                        }
                                    }
                                    if let Some(ref tx) = cfg_save_tx
                                        && let Err(err) = tx
                                            .send(ConfigSaveMsg::Full {
                                                autostart_changed,
                                                shell_changed,
                                            })
                                            .await
                                    {
                                        tracing::warn!("配置写入队列不可用: {err}");
                                    }
                                    emit(DaemonEvent::Log("设置已应用，正在后台保存。".into()));
                                }
                                DaemonCommand::UpdateWindowPos { is_send, pos } => {
                                    {
                                        let mut g = lock_unpoisoned(&cfg);
                                        if is_send {
                                            g.send_window_pos = Some(pos);
                                        } else {
                                            g.settings_window_pos = Some(pos);
                                        }
                                    }
                                    if let Some(ref tx) = cfg_save_tx
                                        && let Err(err) =
                                            tx.try_send(ConfigSaveMsg::WindowPos { is_send, pos })
                                    {
                                        tracing::debug!("窗口位置保存已合并或队列满: {err}");
                                    }
                                }
                                DaemonCommand::StartService => {
                                    if !service_running {
                                        service_running = true;
                                        emit(DaemonEvent::SessionState("后台服务运行中，正在监听附近设备…".into()));
                                        emit(DaemonEvent::Log("独立纯 Rust 协议后台服务已启动（多设备同时在线 + 代理直连绕过）。".into()));
                                        mdns_watcher.sync_interfaces(false);
                                        mdns_watcher.refresh();
                                    }
                                    if let Some((_, acc)) = &active_account {
                                        let unique: BTreeMap<PeerKey, DeviceEndpoint> = devices_by_instance
                                            .values()
                                            .map(|e| ((e.ip, e.port), e.clone()))
                                            .collect();
                                        for ep in unique.into_values() {
                                            schedule_connect(account_epoch, ep, acc, &cfg, &sessions, &mut connecting, &mut active_connect_aborts, &connect_backoff, &connect_done_tx, false);
                                        }
                                    }
                                }
                                DaemonCommand::Shutdown => {
                                    incoming_offers.clear(&emit);
                                    if let Some(h) = qr_abort.take() {
                                        h.abort();
                                    }
                                    for (_, h) in std::mem::take(&mut active_connect_aborts) {
                                        h.abort();
                                    }
                                    for h in active_send_aborts.drain(..) {
                                        h.abort();
                                    }
                                    let keys: Vec<PeerKey> = sessions.keys().copied().collect();
                                    for key in keys {
                                        if let Some(peer) = sessions.remove(&key) {
                                            let s = peer.abort_workers();
                                            let _ = s.close().await;
                                        }
                                    }
                                    lock_unpoisoned(&cb_state.peers).clear();
                                    // Flush any pending serialized config save before exiting.
                                    if let Some(tx) = cfg_save_tx.take() {
                                        drop(tx);
                                    }
                                    let _ = tokio::time::timeout(
                                        Duration::from_secs(3),
                                        cfg_writer_handle,
                                    )
                                    .await;
                                    break;
                                }
                            }
                        }
                    }
                }
            });
        })
        .expect("spawn runtime thread");

    DaemonHandle {
        tx: cmd_tx,
        rx: evt_rx,
        is_remote_ipc: false,
        shutdown_flushed: None,
    }
}

/// Recursively expand directories into regular files (capped at 500 files for safety).
pub fn expand_send_paths(inputs: Vec<PathBuf>) -> Vec<PathBuf> {
    const MAX_FILES: usize = 500;
    let mut out = Vec::new();
    let mut stack = inputs;
    stack.reverse();
    while let Some(path) = stack.pop() {
        if out.len() >= MAX_FILES {
            break;
        }
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_file() {
            out.push(path);
        } else if meta.is_dir()
            && let Ok(entries) = std::fs::read_dir(&path)
        {
            let mut children: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
            children.sort();
            for c in children.into_iter().rev() {
                stack.push(c);
            }
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn spawn_peer_workers<F>(
    key: PeerKey,
    session: &Session,
    peer_label: String,
    device_name: String,
    cfg: Arc<Mutex<AppConfig>>,
    auto_accept_flag: Arc<AtomicBool>,
    account_epoch_shared: Arc<AtomicU64>,
    cb_state: SharedClipboardState,
    confirm_offer: Option<PeerConfirmOfferFn>,
    emit: F,
) -> (SupervisedTask, SupervisedTask)
where
    F: Fn(DaemonEvent) + Send + Sync + Clone + 'static,
{
    // 1. Per-device MiShare receive loop.
    let mishare = MiShare::new(session.clone(), device_name);
    let sess_r = session.clone();
    let cfg_r = cfg.clone();
    let auto_accept_r = auto_accept_flag;
    let emit_r = emit.clone();
    let peer_r = peer_label.clone();
    let confirm_r = confirm_offer.clone();
    let receive_task = spawn_supervised("mishare-receive", false, emit.clone(), move || {
        let mishare = mishare.clone();
        let sess_r = sess_r.clone();
        let cfg_r = cfg_r.clone();
        let auto_accept_r = auto_accept_r.clone();
        let emit_r = emit_r.clone();
        let peer_r = peer_r.clone();
        let confirm_r = confirm_r.clone();
        async move {
            let dir_label = format!("来自 {peer_r}");
            loop {
                if sess_r.is_closed() {
                    break;
                }
                let dest = lock_unpoisoned(&cfg_r).receive_dir.clone();
                mi_core::warn_on_err!(
                    tokio::fs::create_dir_all(&dest).await,
                    "创建接收目录 {} 失败",
                    dest.display()
                );
                let task = if let Some(policy) =
                    resolve_receive_policy(auto_accept_r.clone(), confirm_r.clone(), peer_r.clone())
                {
                    mishare.receive_files_with_policy(dest.clone(), true, policy)
                } else if auto_accept_r.load(Ordering::Acquire) {
                    mishare.receive_files_with_policy(
                        dest.clone(),
                        true,
                        mi_core::mishare::ReceivePolicy::AutoAccept,
                    )
                } else {
                    mishare.receive_files_with_confirm(dest.clone(), true, None)
                };
                let mut events = task.subscribe();
                let mut session_ended = false;
                loop {
                    let ev = match events.recv().await {
                        Ok(ev) => ev,
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                            tracing::warn!(
                                "MiShare receive events lagged ({peer_r}, skipped={skipped}); continuing"
                            );
                            continue;
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    };
                    if confirm_r.is_none()
                        && matches!(ev, TransferEvent::Offer(_))
                        && !auto_accept_r.load(Ordering::Acquire)
                    {
                        task.cancel();
                        break;
                    }
                    if matches!(
                        ev,
                        TransferEvent::WaitingForIncoming | TransferEvent::Preparing
                    ) {
                        continue;
                    }
                    let show_popup = lock_unpoisoned(&cfg_r).show_transfer_popup;
                    if let TransferEvent::Failed(ref err) = ev {
                        if should_end_session_on_receive_error(sess_r.is_closed(), err) {
                            tracing::info!("MiShare receive stopped cleanly ({peer_r}): {err}");
                            session_ended = true;
                            break;
                        }
                        if err.contains("confirmation callback is required") {
                            tracing::info!("MiShare receive paused cleanly ({peer_r}): {err}");
                            emit_r(DaemonEvent::Log(format!(
                                "已暂停来自 {peer_r} 的自动接收：未配置确认弹窗且未开启自动接收。"
                            )));
                            while !sess_r.is_closed() && !auto_accept_r.load(Ordering::Acquire) {
                                tokio::time::sleep(Duration::from_secs(1)).await;
                            }
                            break;
                        }
                        if err.contains("declined by user") {
                            tracing::info!("MiShare receive declined ({peer_r}): {err}");
                            emit_r(DaemonEvent::Log(format!(
                                "已拒绝来自 {peer_r} 的文件传输。"
                            )));
                            break;
                        }
                        tracing::error!("MiShare receive failed ({peer_r}): {err}");
                        emit_r(DaemonEvent::Log(format!("接收失败 ({peer_r})：{err}")));
                        if show_popup {
                            emit_r(DaemonEvent::TransferUpdated(Some(map_transfer_event(
                                &dir_label, &ev, true,
                            ))));
                        }
                        tokio::time::sleep(Duration::from_secs(1)).await;
                        break;
                    }
                    if show_popup {
                        emit_r(DaemonEvent::TransferUpdated(Some(map_transfer_event(
                            &dir_label, &ev, true,
                        ))));
                    }
                    if let TransferEvent::Complete(_) = ev {
                        if lock_unpoisoned(&cfg_r).auto_open_folder_on_receive {
                            let open_dest = dest.clone();
                            tokio::task::spawn_blocking(move || {
                                mi_core::warn_on_err!(
                                    open::that(&open_dest),
                                    "打开接收目录 {} 失败",
                                    open_dest.display()
                                );
                            });
                        }
                        break;
                    }
                    if matches!(ev, TransferEvent::Cancelled) {
                        break;
                    }
                }
                if session_ended || sess_r.is_closed() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        }
    });

    // 2. Per-device UniversalClipboard inbound listener (registers into shared pool for outbound broadcast).
    let peer_epoch = account_epoch_shared.load(Ordering::Acquire);
    let sess_cb = session.clone();
    let peer_cb = peer_label.clone();
    let cb_state_cb = cb_state.clone();
    let cfg_cb = cfg.clone();
    let epoch_cb = account_epoch_shared;
    let emit_cb = emit.clone();
    let cb_task = spawn_supervised("clipboard-peer", false, emit.clone(), move || {
        let sess_cb = sess_cb.clone();
        let peer_label = peer_cb.clone();
        let cb_state = cb_state_cb.clone();
        let cfg = cfg_cb.clone();
        let epoch_cb = epoch_cb.clone();
        let emit = emit_cb.clone();
        async move {
            if epoch_cb.load(Ordering::Acquire) != peer_epoch {
                return;
            }
            let enabled = lock_unpoisoned(&cfg).clipboard_sync_enabled;
            let Ok(cb) =
                Clipboard::open_with_cache_enabled(&sess_cb, &cb_state.cache_dir, enabled).await
            else {
                emit(DaemonEvent::Log(format!(
                    "剪贴板通道未就绪 ({peer_label})，请确认对端已开启跨设备剪贴板。"
                )));
                return;
            };
            if epoch_cb.load(Ordering::Acquire) != peer_epoch {
                return;
            }
            let peer_gen = NEXT_CLIP_PEER_GEN.fetch_add(1, Ordering::Relaxed);
            lock_unpoisoned(&cb_state.peers)
                .insert(key, (peer_gen, peer_label.clone(), cb.clone()));
            let _peer_guard = PeerClipboardGuard {
                peers: cb_state.peers.clone(),
                key,
                peer_gen,
            };
            let current_enabled = lock_unpoisoned(&cfg).clipboard_sync_enabled;
            if current_enabled != enabled {
                mi_core::warn_on_err!(
                    cb.set_enabled(current_enabled).await,
                    "初始化后更新剪贴板协议状态失败"
                );
            }
            emit(DaemonEvent::Log(format!(
                "跨设备剪贴板通道已连接：{peer_label}"
            )));

            let mut incoming = cb.subscribe();
            loop {
                let content = match incoming.recv().await {
                    Ok(content) => content,
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                        tracing::warn!(
                            "clipboard events lagged ({peer_label}, skipped={skipped}); continuing"
                        );
                        continue;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                };
                if sess_cb.is_closed() {
                    break;
                }
                if epoch_cb.load(Ordering::Acquire) != peer_epoch {
                    break;
                }
                if !lock_unpoisoned(&cfg).clipboard_sync_enabled {
                    continue;
                }
                if let Some(text) = content.text {
                    if epoch_cb.load(Ordering::Acquire) != peer_epoch {
                        break;
                    }
                    {
                        let mut guard = lock_unpoisoned(&cb_state.last_text);
                        if *guard == text {
                            continue;
                        }
                        *guard = text.clone();
                    }
                    let (preview, meta) = clip_text_preview(&text);
                    let text_for_cb = text.clone();
                    let epoch_cb_w = epoch_cb.clone();
                    let cfg_w = cfg.clone();
                    let seq_after = tokio::task::spawn_blocking(move || {
                        if epoch_cb_w.load(Ordering::Acquire) != peer_epoch
                            || !lock_unpoisoned(&cfg_w).clipboard_sync_enabled
                        {
                            return None;
                        }
                        #[cfg(windows)]
                        let mut wrote_ok = false;
                        if let Ok(mut sys_cb) = arboard::Clipboard::new() {
                            #[cfg(windows)]
                            {
                                use arboard::SetExtWindows;
                                let res = sys_cb
                                    .set()
                                    .exclude_from_monitoring()
                                    .exclude_from_cloud()
                                    .exclude_from_history()
                                    .text(text_for_cb);
                                wrote_ok = res.is_ok();
                                mi_core::warn_on_err!(res, "写入系统文本剪贴板失败");
                            }
                            #[cfg(not(windows))]
                            mi_core::warn_on_err!(
                                sys_cb.set_text(text_for_cb),
                                "写入系统文本剪贴板失败"
                            );
                        }
                        #[cfg(windows)]
                        {
                            if wrote_ok {
                                // SAFETY: `GetClipboardSequenceNumber` takes no arguments and returns a monotonic u32.
                                Some(unsafe { win_clip::GetClipboardSequenceNumber() })
                            } else {
                                None
                            }
                        }
                        #[cfg(not(windows))]
                        {
                            None::<u32>
                        }
                    })
                    .await
                    .ok()
                    .flatten();
                    #[cfg(windows)]
                    if let Some(seq) = seq_after {
                        cb_state.last_seq.store(seq, Ordering::Release);
                    }
                    #[cfg(not(windows))]
                    let _ = seq_after;
                    if epoch_cb.load(Ordering::Acquire) != peer_epoch
                        || !lock_unpoisoned(&cfg).clipboard_sync_enabled
                    {
                        break;
                    }
                    emit(DaemonEvent::Log(format!(
                        "已同步来自 {peer_label} 的文本剪贴板。"
                    )));
                    if lock_unpoisoned(&cfg).show_clipboard_popup {
                        emit(DaemonEvent::ClipboardToast {
                            direction: format!("{peer_label} → 电脑"),
                            preview,
                            kind: "text".into(),
                            meta,
                            thumb_path: None,
                        });
                    }
                    let others: Vec<Clipboard> = lock_unpoisoned(&cb_state.peers)
                        .iter()
                        .filter(|(k, _)| **k != key)
                        .map(|(_, (_, _, c))| c.clone())
                        .collect();
                    for other in others {
                        if epoch_cb.load(Ordering::Acquire) != peer_epoch
                            || !lock_unpoisoned(&cfg).clipboard_sync_enabled
                        {
                            break;
                        }
                        let _ = other.send_text(&text).await;
                    }
                } else if let Some(first_img) = content.files.first()
                    && first_img.mime_type.starts_with("image/")
                {
                    const MAX_CLIP_IMG_FILE_BYTES: u64 = 64 * 1024 * 1024;
                    let img_path = first_img.path.clone();
                    let decoded = tokio::task::spawn_blocking(move || {
                        let meta = std::fs::metadata(&img_path).ok()?;
                        if meta.len() > MAX_CLIP_IMG_FILE_BYTES {
                            tracing::warn!(
                                "ignoring oversized inbound clipboard image ({} bytes)",
                                meta.len()
                            );
                            return None;
                        }
                        let bytes = std::fs::read(&img_path).ok()?;
                        let img = mi_core::common::decode_image_limited(&bytes).ok()?;
                        let rgba = img.to_rgba8();
                        let w = rgba.width();
                        let h = rgba.height();
                        let raw = rgba.into_raw();
                        let digest = image_hash(w as usize, h as usize, &raw);
                        Some((w, h, raw, digest, bytes.len() as u64))
                    })
                    .await
                    .ok()
                    .flatten();
                    let Some((w, h, raw, digest, byte_len)) = decoded else {
                        continue;
                    };
                    if cb_state.last_img_hash.swap(digest, Ordering::AcqRel) == digest {
                        continue;
                    }
                    if epoch_cb.load(Ordering::Acquire) != peer_epoch
                        || !lock_unpoisoned(&cfg).clipboard_sync_enabled
                    {
                        break;
                    }
                    *lock_unpoisoned(&cb_state.last_text) = String::new();
                    let epoch_cb_w = epoch_cb.clone();
                    let cfg_w = cfg.clone();
                    let seq_after = tokio::task::spawn_blocking(move || {
                        if epoch_cb_w.load(Ordering::Acquire) != peer_epoch
                            || !lock_unpoisoned(&cfg_w).clipboard_sync_enabled
                        {
                            return None;
                        }
                        let data = arboard::ImageData {
                            width: w as usize,
                            height: h as usize,
                            bytes: std::borrow::Cow::Owned(raw),
                        };
                        #[cfg(windows)]
                        let mut wrote_ok = false;
                        if let Ok(mut sys_cb) = arboard::Clipboard::new() {
                            #[cfg(windows)]
                            {
                                use arboard::SetExtWindows;
                                let res = sys_cb
                                    .set()
                                    .exclude_from_monitoring()
                                    .exclude_from_cloud()
                                    .exclude_from_history()
                                    .image(data);
                                wrote_ok = res.is_ok();
                                mi_core::warn_on_err!(res, "写入系统图片剪贴板失败");
                            }
                            #[cfg(not(windows))]
                            mi_core::warn_on_err!(sys_cb.set_image(data), "写入系统图片剪贴板失败");
                        }
                        #[cfg(windows)]
                        {
                            if wrote_ok {
                                // SAFETY: `GetClipboardSequenceNumber` takes no arguments and returns a monotonic u32.
                                let seq_written = unsafe { win_clip::GetClipboardSequenceNumber() };
                                win_clip::ensure_exclusion_formats(seq_written);
                                // SAFETY: `GetClipboardSequenceNumber` takes no arguments and returns a monotonic u32.
                                Some(unsafe { win_clip::GetClipboardSequenceNumber() })
                            } else {
                                None
                            }
                        }
                        #[cfg(not(windows))]
                        {
                            None::<u32>
                        }
                    })
                    .await
                    .ok()
                    .flatten();
                    #[cfg(windows)]
                    if let Some(seq) = seq_after {
                        cb_state.last_seq.store(seq, Ordering::Release);
                    }
                    #[cfg(not(windows))]
                    let _ = seq_after;
                    if epoch_cb.load(Ordering::Acquire) != peer_epoch
                        || !lock_unpoisoned(&cfg).clipboard_sync_enabled
                    {
                        break;
                    }
                    emit(DaemonEvent::Log(format!(
                        "已同步来自 {peer_label} 的图片剪贴板。"
                    )));
                    if lock_unpoisoned(&cfg).show_clipboard_popup {
                        emit(DaemonEvent::ClipboardToast {
                            direction: format!("{peer_label} → 电脑"),
                            preview: format!("图片 · {w}×{h}"),
                            kind: "image".into(),
                            meta: format!("{} · 已写入系统剪贴板", format_bytes(byte_len)),
                            thumb_path: Some(first_img.path.to_string_lossy().into_owned()),
                        });
                    }
                    let others: Vec<Clipboard> = lock_unpoisoned(&cb_state.peers)
                        .iter()
                        .filter(|(k, _)| **k != key)
                        .map(|(_, (_, _, c))| c.clone())
                        .collect();
                    for other in others {
                        if epoch_cb.load(Ordering::Acquire) != peer_epoch
                            || !lock_unpoisoned(&cfg).clipboard_sync_enabled
                        {
                            break;
                        }
                        let _ = other
                            .publish(&ClipboardContent {
                                text: None,
                                html: None,
                                files: vec![ClipboardFile {
                                    path: first_img.path.clone(),
                                    mime_type: first_img.mime_type.clone(),
                                }],
                            })
                            .await;
                    }
                } else if !content.files.is_empty() {
                    let count = content.files.len();
                    let first_name = content.files[0]
                        .path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "文件".into());
                    emit(DaemonEvent::Log(format!(
                        "收到来自 {peer_label} 的 {count} 个剪贴板文件。"
                    )));
                    if lock_unpoisoned(&cfg).show_clipboard_popup {
                        emit(DaemonEvent::ClipboardToast {
                            direction: format!("{peer_label} → 电脑"),
                            preview: if count > 1 {
                                format!("{first_name} 等 {count} 个文件")
                            } else {
                                first_name
                            },
                            kind: "file".into(),
                            meta: "已接收至剪贴板缓存".into(),
                            thumb_path: None,
                        });
                    }
                }
            }
            // `_peer_guard` removes `key` on normal exit, abort, or panic.
        }
    });

    (receive_task, cb_task)
}

enum LocalClipSnapshot {
    #[cfg(windows)]
    Sensitive,
    #[cfg(windows)]
    Retry,
    Empty,
    Text(String),
    Image {
        width: u32,
        height: u32,
        digest: u64,
        raw: Vec<u8>,
    },
}

/// Single centralized OS clipboard watcher broadcasting changes to every connected peer.
async fn central_clipboard_watcher_loop<F>(
    cb_state: SharedClipboardState,
    cfg: Arc<Mutex<AppConfig>>,
    account_epoch_shared: Arc<AtomicU64>,
    emit: F,
) where
    F: Fn(DaemonEvent) + Send + Sync + Clone + 'static,
{
    #[cfg(windows)]
    let poll_ms = 600;
    #[cfg(not(windows))]
    let poll_ms = 1400;

    let mut was_sync_enabled = lock_unpoisoned(&cfg).clipboard_sync_enabled;
    let mut poll = tokio::time::interval(Duration::from_millis(poll_ms));
    loop {
        poll.tick().await;
        let sync_enabled = lock_unpoisoned(&cfg).clipboard_sync_enabled;
        if !sync_enabled {
            was_sync_enabled = false;
            continue;
        }
        if should_baseline_on_sync_enable(was_sync_enabled, sync_enabled) {
            was_sync_enabled = true;
            cb_state.reset_baseline();
            continue;
        }
        let watch_epoch = account_epoch_shared.load(Ordering::Acquire);
        let targets: Vec<(String, Clipboard)> = lock_unpoisoned(&cb_state.peers)
            .values()
            .map(|(_, name, cb)| (name.clone(), cb.clone()))
            .collect();
        if targets.is_empty() {
            continue;
        }
        #[cfg(windows)]
        let (prev_seq, cur_seq) = {
            let prev = cb_state.last_seq.load(Ordering::Acquire);
            // SAFETY: `GetClipboardSequenceNumber` takes no arguments and returns a monotonic u32.
            let seq = unsafe { win_clip::GetClipboardSequenceNumber() };
            if seq != 0 && seq == prev {
                continue;
            }
            (prev, seq)
        };
        let snap = tokio::task::spawn_blocking(move || -> LocalClipSnapshot {
            #[cfg(windows)]
            {
                match win_clip::check_sensitivity() {
                    win_clip::ClipboardSensitivity::SkipSensitive => {
                        return LocalClipSnapshot::Sensitive;
                    }
                    win_clip::ClipboardSensitivity::Retry => {
                        return LocalClipSnapshot::Retry;
                    }
                    win_clip::ClipboardSensitivity::Allow => {}
                }
                // SAFETY: `GetClipboardSequenceNumber` takes no arguments and returns a monotonic u32.
                if unsafe { win_clip::GetClipboardSequenceNumber() } != cur_seq {
                    return LocalClipSnapshot::Retry;
                }
            }
            let Ok(mut sys_cb) = arboard::Clipboard::new() else {
                #[cfg(windows)]
                return LocalClipSnapshot::Retry;
                #[cfg(not(windows))]
                return LocalClipSnapshot::Empty;
            };
            let read = if let Ok(txt) = sys_cb.get_text()
                && !txt.is_empty()
            {
                LocalClipSnapshot::Text(txt)
            } else if let Ok(img) = sys_cb.get_image() {
                let raw = img.bytes.into_owned();
                let digest = image_hash(img.width, img.height, &raw);
                LocalClipSnapshot::Image {
                    width: img.width as u32,
                    height: img.height as u32,
                    digest,
                    raw,
                }
            } else {
                LocalClipSnapshot::Empty
            };
            #[cfg(windows)]
            // SAFETY: `GetClipboardSequenceNumber` takes no arguments and returns a monotonic u32.
            if unsafe { win_clip::GetClipboardSequenceNumber() } != cur_seq {
                return LocalClipSnapshot::Retry;
            }
            read
        })
        .await
        .unwrap_or(LocalClipSnapshot::Empty);
        if account_epoch_shared.load(Ordering::Acquire) != watch_epoch
            || !lock_unpoisoned(&cfg).clipboard_sync_enabled
        {
            continue;
        }
        #[cfg(not(windows))]
        if cb_state.baseline_pending.swap(false, Ordering::AcqRel) {
            match snap {
                LocalClipSnapshot::Text(txt) => {
                    *lock_unpoisoned(&cb_state.last_text) = txt;
                }
                LocalClipSnapshot::Image { digest, .. } => {
                    cb_state.last_img_hash.store(digest, Ordering::Release);
                    *lock_unpoisoned(&cb_state.last_text) = String::new();
                }
                LocalClipSnapshot::Empty => {}
            }
            continue;
        }
        #[cfg(windows)]
        {
            if matches!(snap, LocalClipSnapshot::Retry) {
                continue;
            }
            let _ = cb_state.last_seq.compare_exchange(
                prev_seq,
                cur_seq,
                Ordering::AcqRel,
                Ordering::Acquire,
            );
            if matches!(snap, LocalClipSnapshot::Sensitive) {
                tracing::debug!("skipping sensitive clipboard item (exclusion marker present)");
                continue;
            }
        }
        match snap {
            LocalClipSnapshot::Text(txt) => {
                let changed = {
                    let mut guard = lock_unpoisoned(&cb_state.last_text);
                    if *guard != txt {
                        *guard = txt.clone();
                        true
                    } else {
                        false
                    }
                };
                if changed {
                    let mut sent_names = Vec::new();
                    for (name, cb) in &targets {
                        if account_epoch_shared.load(Ordering::Acquire) != watch_epoch
                            || !lock_unpoisoned(&cfg).clipboard_sync_enabled
                        {
                            break;
                        }
                        if cb.send_text(&txt).await.is_ok() {
                            sent_names.push(name.clone());
                        }
                    }
                    if !sent_names.is_empty() {
                        let target_label = if sent_names.len() == 1 {
                            sent_names[0].clone()
                        } else {
                            format!("{} 台设备", sent_names.len())
                        };
                        emit(DaemonEvent::Log(format!(
                            "已同步文本剪贴板至 {target_label}。"
                        )));
                        if lock_unpoisoned(&cfg).show_clipboard_popup {
                            let (preview, meta) = clip_text_preview(&txt);
                            emit(DaemonEvent::ClipboardToast {
                                direction: format!("电脑 → {target_label}"),
                                preview,
                                kind: "text".into(),
                                meta,
                                thumb_path: None,
                            });
                        }
                    }
                }
            }
            LocalClipSnapshot::Image {
                width: w,
                height: he,
                digest,
                raw,
            } if digest != cb_state.last_img_hash.load(Ordering::Acquire) => {
                if account_epoch_shared.load(Ordering::Acquire) != watch_epoch
                    || !lock_unpoisoned(&cfg).clipboard_sync_enabled
                {
                    continue;
                }
                cb_state.last_img_hash.store(digest, Ordering::Release);
                *lock_unpoisoned(&cb_state.last_text) = String::new();
                let outbound_dir = cb_state.outbound_dir.clone();
                let epoch_save = account_epoch_shared.clone();
                let saved = tokio::task::spawn_blocking(move || {
                    if epoch_save.load(Ordering::Acquire) != watch_epoch {
                        return None;
                    }
                    let _ = std::fs::create_dir_all(&outbound_dir);
                    let final_path = outbound_dir.join(format!("clip-{digest}.png"));
                    let tmp_path = outbound_dir
                        .join(format!("clip-{digest}-{}.tmp.png", uuid::Uuid::new_v4()));
                    let buf = image::RgbaImage::from_raw(w, he, raw)?;
                    if buf.save(&tmp_path).is_err() {
                        let _ = std::fs::remove_file(&tmp_path);
                        return None;
                    }
                    if epoch_save.load(Ordering::Acquire) != watch_epoch {
                        let _ = std::fs::remove_file(&tmp_path);
                        return None;
                    }
                    if std::fs::rename(&tmp_path, &final_path).is_err() {
                        let _ = std::fs::remove_file(&tmp_path);
                        return None;
                    }
                    let byte_len = std::fs::metadata(&final_path).map(|m| m.len()).unwrap_or(0);
                    mi_core::clipboard::prune_cache_dir_with_protect(
                        &outbound_dir,
                        Some(&final_path),
                    );
                    Some((final_path, byte_len))
                })
                .await
                .ok()
                .flatten();
                if let Some((tmp, byte_len)) = saved {
                    let mut sent_names = Vec::new();
                    for (name, cb) in &targets {
                        if account_epoch_shared.load(Ordering::Acquire) != watch_epoch
                            || !lock_unpoisoned(&cfg).clipboard_sync_enabled
                        {
                            break;
                        }
                        if cb
                            .publish(&ClipboardContent {
                                text: None,
                                html: None,
                                files: vec![ClipboardFile {
                                    path: tmp.clone(),
                                    mime_type: "image/png".into(),
                                }],
                            })
                            .await
                            .is_ok()
                        {
                            sent_names.push(name.clone());
                        }
                    }
                    if !sent_names.is_empty() {
                        let target_label = if sent_names.len() == 1 {
                            sent_names[0].clone()
                        } else {
                            format!("{} 台设备", sent_names.len())
                        };
                        emit(DaemonEvent::Log(format!(
                            "已同步图片剪贴板至 {target_label}。"
                        )));
                        if lock_unpoisoned(&cfg).show_clipboard_popup {
                            emit(DaemonEvent::ClipboardToast {
                                direction: format!("电脑 → {target_label}"),
                                preview: format!("图片 · {w}×{he}"),
                                kind: "image".into(),
                                meta: format!("{} · 已同步至对端", format_bytes(byte_len)),
                                thumb_path: Some(tmp.to_string_lossy().into_owned()),
                            });
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

fn map_transfer_event(direction: &str, ev: &TransferEvent, show_popup: bool) -> TransferSnapshot {
    match ev {
        TransferEvent::Preparing => TransferSnapshot {
            direction: direction.into(),
            filename: "正在准备…".into(),
            transferred: 0,
            total: 1,
            status: "准备中".into(),
            done: false,
            failed: false,
            show_popup,
        },
        TransferEvent::WaitingForIncoming => TransferSnapshot {
            direction: direction.into(),
            filename: "等待对端发送".into(),
            transferred: 0,
            total: 1,
            status: "等待中".into(),
            done: false,
            failed: false,
            show_popup,
        },
        TransferEvent::WaitingForPhone => TransferSnapshot {
            direction: direction.into(),
            filename: "等待对端确认接收…".into(),
            transferred: 0,
            total: 1,
            status: "等待确认".into(),
            done: false,
            failed: false,
            show_popup,
        },
        TransferEvent::Offer(files) => TransferSnapshot {
            direction: direction.into(),
            filename: files
                .first()
                .map(|f| f.name.clone())
                .unwrap_or_else(|| "文件".into()),
            transferred: 0,
            total: files.iter().map(|f| f.size).sum::<u64>().max(1),
            status: format!("共 {} 个文件", files.len()),
            done: false,
            failed: false,
            show_popup,
        },
        TransferEvent::Progress {
            filename,
            transferred,
            total,
            file_index,
            file_count,
        } => TransferSnapshot {
            direction: direction.into(),
            filename: filename.clone(),
            transferred: *transferred,
            total: (*total).max(1),
            status: format!("正在传输 ({file_index}/{file_count})"),
            done: false,
            failed: false,
            show_popup,
        },
        TransferEvent::FileComplete(f) => TransferSnapshot {
            direction: direction.into(),
            filename: f.info.name.clone(),
            transferred: f.info.size,
            total: f.info.size.max(1),
            status: "文件已完成".into(),
            done: false,
            failed: false,
            show_popup,
        },
        TransferEvent::Complete(s) => TransferSnapshot {
            direction: direction.into(),
            filename: format!("已完成 {} 个文件", s.files.len()),
            transferred: s.bytes,
            total: s.bytes.max(1),
            status: "传输完成".into(),
            done: true,
            failed: false,
            show_popup,
        },
        TransferEvent::Cancelled => TransferSnapshot {
            direction: direction.into(),
            filename: "已取消".into(),
            transferred: 0,
            total: 1,
            status: "已取消".into(),
            done: true,
            failed: true,
            show_popup,
        },
        TransferEvent::Failed(e) => TransferSnapshot {
            direction: direction.into(),
            filename: "传输失败".into(),
            transferred: 0,
            total: 1,
            status: e.clone(),
            done: true,
            failed: true,
            show_popup,
        },
    }
}

fn clip_text_preview(text: &str) -> (String, String) {
    let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
    let total_chars = normalized.chars().count();
    let lines: Vec<&str> = normalized
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    let joined = if lines.is_empty() {
        normalized.trim().to_string()
    } else if lines.len() <= 3 {
        lines.join("\n")
    } else {
        format!("{}\n{}\n{}…", lines[0], lines[1], lines[2])
    };
    let chars: Vec<char> = joined.chars().collect();
    let preview = if chars.len() <= 140 {
        joined
    } else {
        let head: String = chars[..139].iter().collect();
        format!("{head}…")
    };
    let line_note = if lines.len() > 1 {
        format!("共 {total_chars} 字符 · {} 行", lines.len())
    } else {
        format!("共 {total_chars} 字符")
    };
    (preview, line_note)
}

pub fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else if bytes < 1024 * 1024 * 1024 {
        format!("{:.2} MB", bytes as f64 / (1024.0 * 1024.0))
    } else {
        format!("{:.2} GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    }
}

fn image_hash(width: usize, height: usize, bytes: &[u8]) -> u64 {
    // Fast full-buffer 64-bit FNV-1a mixing 8-byte words + tail bytes so identical-resolution
    // screenshots differing only in the middle never collide.
    const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut h = FNV_OFFSET;
    for v in [width as u64, height as u64, bytes.len() as u64] {
        h ^= v;
        h = h.wrapping_mul(FNV_PRIME);
    }
    let (chunks, remainder) = bytes.as_chunks::<8>();
    for chunk in chunks {
        h ^= u64::from_le_bytes(*chunk);
        h = h.wrapping_mul(FNV_PRIME);
    }
    for &b in remainder {
        h ^= u64::from(b);
        h = h.wrapping_mul(FNV_PRIME);
    }
    h
}

#[cfg(windows)]
mod win_clip {
    use core::ffi::c_void;
    use std::sync::OnceLock;

    const GMEM_MOVEABLE: u32 = 0x0002;

    #[link(name = "user32")]
    unsafe extern "system" {
        pub(super) fn GetClipboardSequenceNumber() -> u32;
        fn RegisterClipboardFormatW(lpsz_format: *const u16) -> u32;
        fn IsClipboardFormatAvailable(format: u32) -> i32;
        fn OpenClipboard(hwnd_new_owner: isize) -> i32;
        fn CloseClipboard() -> i32;
        fn GetClipboardData(u_format: u32) -> isize;
        fn SetClipboardData(u_format: u32, h_mem: isize) -> isize;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GlobalAlloc(u_flags: u32, dw_bytes: usize) -> isize;
        fn GlobalFree(h_mem: isize) -> isize;
        fn GlobalLock(h_mem: isize) -> *mut c_void;
        fn GlobalUnlock(h_mem: isize) -> i32;
        fn GlobalSize(h_mem: isize) -> usize;
    }

    struct ClipboardOpenGuard;
    impl Drop for ClipboardOpenGuard {
        fn drop(&mut self) {
            // SAFETY: Constructed only after `OpenClipboard(0)` returned nonzero.
            unsafe {
                CloseClipboard();
            }
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) enum ClipboardSensitivity {
        Allow,
        SkipSensitive,
        Retry,
    }

    fn format_id(slot: &'static OnceLock<u32>, name: &str) -> u32 {
        *slot.get_or_init(|| {
            let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
            // SAFETY: `wide` is a valid NUL-terminated UTF-16 string.
            unsafe { RegisterClipboardFormatW(wide.as_ptr()) }
        })
    }

    fn fmt_exclude_monitor() -> u32 {
        static FMT: OnceLock<u32> = OnceLock::new();
        format_id(&FMT, "ExcludeClipboardContentFromMonitorProcessing")
    }

    fn fmt_can_history() -> u32 {
        static FMT: OnceLock<u32> = OnceLock::new();
        format_id(&FMT, "CanIncludeInClipboardHistory")
    }

    fn fmt_can_cloud() -> u32 {
        static FMT: OnceLock<u32> = OnceLock::new();
        format_id(&FMT, "CanUploadToCloudClipboard")
    }

    fn fmt_viewer_ignore() -> u32 {
        static FMT: OnceLock<u32> = OnceLock::new();
        format_id(&FMT, "Clipboard Viewer Ignore")
    }

    fn is_available(fmt: u32) -> bool {
        // SAFETY: `IsClipboardFormatAvailable` does not require an open clipboard.
        fmt != 0 && unsafe { IsClipboardFormatAvailable(fmt) } != 0
    }

    /// Requires an active `OpenClipboard` lock held by the caller.
    unsafe fn format_dword_disallowed(fmt: u32) -> bool {
        // SAFETY: Caller holds `OpenClipboard`; returned handle is owned by the clipboard.
        let h = unsafe { GetClipboardData(fmt) };
        if h == 0 {
            return true;
        }
        // SAFETY: `h` is a non-null clipboard HGLOBAL valid until `CloseClipboard`.
        let size = unsafe { GlobalSize(h) };
        if size < 4 {
            return true;
        }
        // SAFETY: `h` is valid; lock and copy 4 bytes within `size >= 4`, then unlock.
        let ptr = unsafe { GlobalLock(h) };
        if ptr.is_null() {
            return true;
        }
        let mut bytes = [0u8; 4];
        // SAFETY: `ptr` is non-null and at least 4 bytes are readable.
        unsafe {
            std::ptr::copy_nonoverlapping(ptr as *const u8, bytes.as_mut_ptr(), 4);
            GlobalUnlock(h);
        }
        u32::from_le_bytes(bytes) == 0
    }

    fn set_dword_zero(fmt: u32) -> bool {
        // SAFETY: Allocates a 4-byte moveable HGLOBAL for clipboard transfer.
        let h = unsafe { GlobalAlloc(GMEM_MOVEABLE, 4) };
        if h == 0 {
            return false;
        }
        // SAFETY: `h` is a newly allocated valid 4-byte HGLOBAL.
        let ptr = unsafe { GlobalLock(h) };
        if ptr.is_null() {
            // SAFETY: `h` was not transferred to the clipboard; release it.
            unsafe { GlobalFree(h) };
            return false;
        }
        // SAFETY: `ptr` points to 4 writable bytes; unlocked prior to `SetClipboardData`.
        unsafe {
            std::ptr::write_unaligned(ptr as *mut u32, 0u32);
            GlobalUnlock(h);
        }
        // SAFETY: Caller holds `OpenClipboard`; on success the OS assumes ownership of `h`.
        if unsafe { SetClipboardData(fmt, h) } == 0 {
            // SAFETY: `SetClipboardData` failed, so caller retains ownership of `h`.
            unsafe { GlobalFree(h) };
            return false;
        }
        true
    }

    pub(super) fn check_sensitivity() -> ClipboardSensitivity {
        let f_exclude = fmt_exclude_monitor();
        let f_ignore = fmt_viewer_ignore();
        let f_history = fmt_can_history();
        let f_cloud = fmt_can_cloud();

        if is_available(f_exclude) || is_available(f_ignore) {
            return ClipboardSensitivity::SkipSensitive;
        }
        let has_history = is_available(f_history);
        let has_cloud = is_available(f_cloud);
        if !has_history && !has_cloud {
            return ClipboardSensitivity::Allow;
        }
        // SAFETY: `OpenClipboard(0)` is paired with `ClipboardOpenGuard` drop.
        if unsafe { OpenClipboard(0) } == 0 {
            return ClipboardSensitivity::Retry;
        }
        let _guard = ClipboardOpenGuard;
        // SAFETY: `_guard` holds an active `OpenClipboard` lock.
        unsafe {
            if (has_history && format_dword_disallowed(f_history))
                || (has_cloud && format_dword_disallowed(f_cloud))
            {
                return ClipboardSensitivity::SkipSensitive;
            }
        }
        ClipboardSensitivity::Allow
    }

    /// Best-effort fallback to attach exclusion markers when the writer backend omits them
    /// (e.g. `arboard` 3.7 `Set::image` does not invoke `add_clipboard_exclusions`).
    /// Only modifies the clipboard if the OS sequence number still matches `expected_seq`.
    pub(super) fn ensure_exclusion_formats(expected_seq: u32) {
        let fmts = [fmt_exclude_monitor(), fmt_can_history(), fmt_can_cloud()];
        if fmts.iter().all(|&f| f == 0 || is_available(f)) {
            return;
        }
        // SAFETY: `GetClipboardSequenceNumber` takes no arguments and returns a monotonic u32.
        if expected_seq != 0 && unsafe { GetClipboardSequenceNumber() } != expected_seq {
            return;
        }
        // SAFETY: `OpenClipboard(0)` is paired with `ClipboardOpenGuard` drop.
        if unsafe { OpenClipboard(0) } == 0 {
            tracing::debug!("failed to open clipboard to attach exclusion markers");
            return;
        }
        let _guard = ClipboardOpenGuard;
        // Re-check under the clipboard lock so a concurrent user copy is never tainted.
        // SAFETY: `GetClipboardSequenceNumber` takes no arguments and returns a monotonic u32.
        if expected_seq != 0 && unsafe { GetClipboardSequenceNumber() } != expected_seq {
            return;
        }
        for fmt in fmts {
            if fmt != 0 && !is_available(fmt) && !set_dword_zero(fmt) {
                tracing::debug!("failed to attach clipboard exclusion format {fmt}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn linux_offer_broker_preserves_concurrent_offers_and_only_responds_once() {
        let broker = std::sync::Arc::new(super::IncomingOfferBroker::default());
        let snapshots = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let captured = snapshots.clone();
        let emit = move |ev| {
            if let super::DaemonEvent::IncomingOffers(offers) = ev {
                captured.lock().unwrap().push(offers);
            }
        };
        let cb = broker.callback(emit.clone());
        let mut first = cb("phone A".into(), &[]);
        let second = cb("phone B".into(), &[]);
        let ids: Vec<_> = snapshots
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .iter()
            .map(|o| o.id)
            .collect();
        assert_eq!(ids.len(), 2);
        broker.respond(ids[0], true, &emit);
        broker.respond(ids[0], false, &emit);
        assert!(first.try_recv().unwrap());
        assert_eq!(snapshots.lock().unwrap().last().unwrap().len(), 1);
        broker.clear(&emit);
        assert!(!second.await.unwrap());
        assert!(snapshots.lock().unwrap().last().unwrap().is_empty());
    }

    use super::*;

    #[test]
    fn expand_send_paths_recursively_collects_regular_files() {
        let root = std::env::temp_dir().join(format!("mh-expand-{}", uuid::Uuid::new_v4()));
        let sub = root.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        let f1 = root.join("a.txt");
        let f2 = sub.join("b.txt");
        std::fs::write(&f1, b"1").unwrap();
        std::fs::write(&f2, b"22").unwrap();
        let expanded = expand_send_paths(vec![root.clone()]);
        assert_eq!(expanded.len(), 2);
        assert!(expanded.contains(&f1));
        assert!(expanded.contains(&f2));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn clip_text_preview_caps_lines_and_reports_count() {
        let (preview, meta) = clip_text_preview("line1\nline2\nline3\nline4");
        assert!(preview.contains("line1\nline2\nline3…"));
        assert!(!preview.contains("line4"));
        assert!(meta.contains("4 行"));
    }

    #[test]
    fn image_hash_detects_middle_pixel_changes() {
        let mut a = vec![0x11u8; 16 * 1024];
        let mut b = a.clone();
        b[8192] = 0x99;
        assert_ne!(image_hash(64, 64, &a), image_hash(64, 64, &b));
        a[8192] = 0x99;
        assert_eq!(image_hash(64, 64, &a), image_hash(64, 64, &b));
    }

    #[test]
    fn prune_clipboard_cache_removes_nested_uuid_dirs_by_count_and_capacity() {
        let root = std::env::temp_dir().join(format!("mhc-cb-prune-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();

        // Create 66 nested `<uuid>/<uuid>/file.bin` directories (exceeding the 64-item limit).
        for i in 0..66 {
            let inner = root
                .join(format!("job-{i:02}"))
                .join(uuid::Uuid::new_v4().to_string());
            std::fs::create_dir_all(&inner).unwrap();
            std::fs::write(inner.join("clip.bin"), vec![0u8; 1024]).unwrap();
            std::thread::sleep(Duration::from_millis(2));
        }
        mi_core::clipboard::prune_cache_dir(&root);
        let remaining_after_count: Vec<_> = std::fs::read_dir(&root).unwrap().flatten().collect();
        assert_eq!(remaining_after_count.len(), 64);

        // A single valid 33 MiB nested file must survive pruning (cache cap >= 256 MiB > 64 MiB max file).
        let big_inner = root.join("big-job").join("inner");
        std::fs::create_dir_all(&big_inner).unwrap();
        let big_file = std::fs::File::create(big_inner.join("huge.bin")).unwrap();
        big_file.set_len(33 * 1024 * 1024).unwrap();
        drop(big_file);
        mi_core::clipboard::prune_cache_dir(&root);
        assert!(root.join("big-job").exists());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn receive_error_only_ends_session_when_session_is_closed() {
        for err in [
            "MiExpress control channel closed",
            "channel closed",
            "connection is closed",
            "peer returned 36018",
        ] {
            assert!(!should_end_session_on_receive_error(false, err));
            assert!(should_end_session_on_receive_error(true, err));
        }
    }

    #[test]
    fn dynamic_receive_policy_reflects_toggled_auto_accept_flag() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let flag = Arc::new(AtomicBool::new(true));
            let prompted = Arc::new(AtomicU32::new(0));
            let prompted_c = prompted.clone();
            let confirm: PeerConfirmOfferFn = Arc::new(move |_peer, _files| {
                prompted_c.fetch_add(1, Ordering::AcqRel);
                let (tx, rx) = tokio::sync::oneshot::channel();
                let _ = tx.send(false);
                rx
            });
            let Some(mi_core::mishare::ReceivePolicy::Confirm(cb)) =
                resolve_receive_policy(flag.clone(), Some(confirm), "Phone".into())
            else {
                panic!("expected Confirm policy wrapper");
            };

            assert!(cb(&[]).await.unwrap());
            assert_eq!(prompted.load(Ordering::Acquire), 0);

            flag.store(false, Ordering::Release);
            assert!(!cb(&[]).await.unwrap());
            assert_eq!(prompted.load(Ordering::Acquire), 1);
        });
    }

    #[test]
    fn clipboard_baseline_prevents_initial_and_reenable_burst() {
        let state = SharedClipboardState::new(PathBuf::from("dummy-cache"));
        assert_eq!(
            state.last_seq.load(Ordering::Acquire),
            current_os_clipboard_seq()
        );
        assert!(state.outbound_dir.ends_with("outbound_images"));
        assert!(should_baseline_on_sync_enable(false, true));
        assert!(!should_baseline_on_sync_enable(true, true));
        assert!(!should_baseline_on_sync_enable(true, false));
        assert!(!should_baseline_on_sync_enable(false, false));
    }

    #[test]
    fn spawn_supervised_restarts_panicking_task_and_notifies() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let runs = Arc::new(AtomicU32::new(0));
            let logs = Arc::new(Mutex::new(Vec::<String>::new()));
            let runs_f = runs.clone();
            let logs_e = logs.clone();
            let mut task = spawn_supervised(
                "test-worker",
                false,
                move |ev| {
                    if let DaemonEvent::Log(msg) = ev {
                        logs_e.lock().unwrap().push(msg);
                    }
                },
                move || {
                    let r = runs_f.clone();
                    async move {
                        if r.fetch_add(1, Ordering::AcqRel) == 0 {
                            panic!("boom");
                        }
                    }
                },
            );
            let _ = tokio::time::timeout(Duration::from_secs(3), &mut task.monitor).await;
            assert_eq!(runs.load(Ordering::Acquire), 2);
            assert!(
                logs.lock()
                    .unwrap()
                    .iter()
                    .any(|m| m.contains("test-worker") && m.contains("自动重启"))
            );
        });
    }
}
