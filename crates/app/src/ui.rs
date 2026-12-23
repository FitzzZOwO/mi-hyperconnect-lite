//! Pixel-faithful Light-Mode 3-step wizard + Feature Hub matching Mi HyperConnect Lite v1.4.2.
//! Every row uses explicit computed widths (zero nested right-to-left clipping/overlap bugs).
use crate::{
    daemon::{DaemonCommand, DaemonEvent, DaemonHandle, IncomingOffer, TransferSnapshot},
    diagnostics::{self, DiagnosticReport, Severity},
    tray::{AppTray, TrayAction},
    win32_window,
};
use egui::{
    Align, Align2, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Frame,
    Layout, Margin, Pos2, Rect, RichText, Sense, Stroke, StrokeKind, TextureHandle, TextureOptions,
    Vec2, ViewportCommand,
};
use mi_core::{AccountRecord, AppConfig, config::TrayOpenMode, discovery::DeviceEndpoint, paths};
use std::{
    collections::VecDeque,
    path::PathBuf,
    sync::{Arc, atomic::AtomicBool},
};

// Exact v1.4.2 Light-Mode palette
const WIN_BG: Color32 = Color32::WHITE;
const OUTER_BORDER: Color32 = Color32::from_rgb(203, 213, 225);
const CARD_BG: Color32 = Color32::from_rgb(248, 250, 252);
const CARD_BORDER: Color32 = Color32::from_rgb(226, 232, 240);
const STEP_TRACK_BG: Color32 = Color32::from_rgb(241, 245, 249);
const TEXT_PRIMARY: Color32 = Color32::from_rgb(15, 23, 42);
const TEXT_SECONDARY: Color32 = Color32::from_rgb(71, 85, 105);
const TEXT_MUTED: Color32 = Color32::from_rgb(100, 116, 139);
const BLUE: Color32 = Color32::from_rgb(24, 119, 242);
const BLUE_HOVER: Color32 = Color32::from_rgb(17, 98, 206);
const BLUE_LINK: Color32 = Color32::from_rgb(37, 99, 235);
const GREEN: Color32 = Color32::from_rgb(22, 163, 74);
const GREEN_TEXT: Color32 = Color32::from_rgb(21, 128, 61);
const GREEN_BG: Color32 = Color32::from_rgb(230, 247, 237);
const GREEN_BORDER: Color32 = Color32::from_rgb(187, 230, 204);
const AMBER: Color32 = Color32::from_rgb(180, 83, 9);
const RED: Color32 = Color32::from_rgb(220, 38, 38);
const BTN_SOFT_BG: Color32 = Color32::from_rgb(237, 242, 247);
const BTN_SOFT_HOVER: Color32 = Color32::from_rgb(226, 232, 240);
const TOGGLE_OFF: Color32 = Color32::from_rgb(203, 213, 225);
const DIVIDER: Color32 = Color32::from_rgb(226, 232, 240);

pub const WIN_W: f32 = 448.0;
pub const WIN_H_LOGIN: f32 = 536.0;
pub const WIN_H_SETTINGS: f32 = 790.0;
pub const WIN_H_LAUNCH: f32 = 564.0;
pub const WIN_H_SEND: f32 = 520.0;
pub const WIN_H_SEND_CONTEXT: f32 = 444.0;
const MAX_AVATAR_BYTES: u64 = 20 * 1024 * 1024;
const DIAG_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
const SEND_AWAITING_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SendUiMode {
    /// Launched from Windows right-click / SendTo with preselected files (compact view).
    ContextMenu,
    /// Launched from Settings / Tray or transitioned after a right-click send completes.
    InApp,
}

impl SendUiMode {
    pub fn window_height(self) -> f32 {
        match self {
            SendUiMode::ContextMenu => WIN_H_SEND_CONTEXT,
            SendUiMode::InApp => WIN_H_SEND,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    Login,
    Settings,
    Launch,
    SendFiles,
}

impl Screen {
    pub fn window_height(self) -> f32 {
        match self {
            Screen::Login => WIN_H_LOGIN,
            Screen::Settings => WIN_H_SETTINGS,
            Screen::Launch => WIN_H_LAUNCH,
            Screen::SendFiles => WIN_H_SEND,
        }
    }
}

pub struct MiApp {
    screen: Screen,
    config: AppConfig,
    account: Option<AccountRecord>,
    avatar_tex: Option<TextureHandle>,
    avatar_loaded_path: Option<PathBuf>,
    qr_tex: Option<TextureHandle>,
    show_qr_panel: bool,
    qr_status: String,
    session_status: String,
    devices: Vec<DeviceEndpoint>,
    connected_peers: Vec<(std::net::Ipv4Addr, u16)>,
    send_queue: Vec<PathBuf>,
    send_mode: SendUiMode,
    send_awaiting_result: bool,
    send_awaiting_since: Option<std::time::Instant>,
    send_result_overlay: Option<(bool, String, std::time::Instant)>,
    transfer: Option<TransferSnapshot>,
    incoming_offers: Vec<IncomingOffer>,
    logs: VecDeque<String>,
    daemon: Option<DaemonHandle>,
    preview_mode: bool,
    feature_hub_mode: bool,
    tray: Option<AppTray>,
    tray_state_mode: TrayOpenMode,
    allow_quit: bool,
    last_window_h: f32,
    last_outer_pos: Option<[f32; 2]>,
    pos_dirty_at: Option<std::time::Instant>,
    show_devices_modal: bool,
    show_logs_modal: bool,
    show_diagnostics_modal: bool,
    diag_report: Option<DiagnosticReport>,
    diag_rx: Option<std::sync::mpsc::Receiver<DiagnosticReport>>,
    diag_deadline: Option<std::time::Instant>,
    diag_timed_out: bool,
    diag_copied: bool,
    path_text: String,
    dir_presets: Vec<(&'static str, PathBuf)>,
    dir_exists: bool,
    dir_check_rx: Option<std::sync::mpsc::Receiver<(u64, bool)>>,
    dir_check_gen: u64,
    dir_check_due_at: Option<std::time::Instant>,
    dir_check_started_at: Option<std::time::Instant>,
    rounded_applied: bool,
    window_visible: Arc<AtomicBool>,
}

impl MiApp {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        config: AppConfig,
        initial_screen: Screen,
        preview_step: Option<u8>,
        initial_send_files: Vec<PathBuf>,
        send_mode: SendUiMode,
    ) -> Self {
        install_light_theme_and_fonts(&cc.egui_ctx);
        let preview_mode = preview_step.is_some();
        let feature_hub_mode = config.setup_completed && preview_step.is_none();
        let path_text = config.receive_dir.display().to_string();

        let (account, qr_status, session_status, devices) = if preview_mode {
            let demo_acc = AccountRecord {
                id: "demo-pc".into(),
                user_id: "1234567890".into(),
                profile: mi_core::DeviceProfile::Pc,
                region: mi_core::ServiceRegion::Cn,
                label: "小米用户".into(),
                avatar_path: None,
            };
            let demo_dev = vec![
                DeviceEndpoint {
                    local_ip: std::net::Ipv4Addr::new(192, 168, 1, 10),
                    ip: std::net::Ipv4Addr::new(192, 168, 1, 24),
                    port: 51888,
                    name: "Xiaomi 17 Pro".into(),
                    device_type: 1,
                    instance: "demo1".into(),
                },
                DeviceEndpoint {
                    local_ip: std::net::Ipv4Addr::new(192, 168, 1, 10),
                    ip: std::net::Ipv4Addr::new(192, 168, 1, 25),
                    port: 51888,
                    name: "Xiaomi Pad".into(),
                    device_type: 2,
                    instance: "demo2".into(),
                },
            ];
            (
                Some(demo_acc),
                "扫码登录已就绪".into(),
                "已就绪 · 在线 2 台设备".into(),
                demo_dev,
            )
        } else {
            (
                None,
                "点击下方按钮生成二维码，使用小米手机/平板扫码登录".into(),
                "等待启动".into(),
                Vec::new(),
            )
        };

        let window_visible = Arc::new(AtomicBool::new(true));
        let (daemon, tray) = if preview_mode {
            (None, None)
        } else {
            match crate::ipc::ensure_daemon_and_connect(
                cc.egui_ctx.clone(),
                initial_screen == Screen::SendFiles,
            ) {
                Ok(h) => {
                    if config.setup_completed {
                        let _ = h.tx.try_send(DaemonCommand::StartService);
                    }
                    // Remote daemon owns the system tray icon (avoids duplicate icons!).
                    (Some(h), None)
                }
                Err(e) => {
                    tracing::warn!("IPC unavailable, falling back to in-process daemon: {e:#}");
                    let popup_tx = crate::popup_win32::spawn_popup_thread();
                    let confirm_fn = crate::popup_win32::make_confirm_offer_fn(popup_tx);
                    // Non-primary fallback: skip destructive P2P/partial startup cleanup.
                    let h = crate::daemon::spawn_daemon_with_sink(
                        config.clone(),
                        false,
                        |_| {},
                        Some((cc.egui_ctx.clone(), window_visible.clone())),
                        Some(confirm_fn),
                    );
                    if config.setup_completed {
                        let _ = h.tx.try_send(DaemonCommand::StartService);
                    }
                    let tr = if config.show_tray_icon {
                        let ctx_wake = cc.egui_ctx.clone();
                        AppTray::new(
                            Arc::new(move || ctx_wake.request_repaint()),
                            config.tray_open_mode,
                        )
                        .ok()
                    } else {
                        None
                    };
                    (Some(h), tr)
                }
            }
        };
        let dir_presets = build_dir_presets();
        let (dir_exists, dir_check_rx, dir_check_gen, dir_check_started_at) = if preview_mode {
            (true, None, 0, None)
        } else {
            let (tx, rx) = std::sync::mpsc::channel();
            let path = config.receive_dir.clone();
            let ctx_wake = cc.egui_ctx.clone();
            let started = std::thread::Builder::new()
                .name("mi-dir-check".into())
                .spawn(move || {
                    let exists = path.exists();
                    let _ = tx.send((1u64, exists));
                    ctx_wake.request_repaint();
                })
                .ok();
            if started.is_some() {
                (false, Some(rx), 1, Some(std::time::Instant::now()))
            } else {
                (false, None, 1, None)
            }
        };

        let connected_peers = if preview_mode {
            vec![
                (std::net::Ipv4Addr::new(192, 168, 1, 24), 51888),
                (std::net::Ipv4Addr::new(192, 168, 1, 25), 51888),
            ]
        } else {
            Vec::new()
        };

        let tray_state_mode = config.tray_open_mode;
        let initial_h = match initial_screen {
            Screen::SendFiles => send_mode.window_height(),
            other => other.window_height(),
        };
        Self {
            screen: initial_screen,
            config,
            account,
            avatar_tex: None,
            avatar_loaded_path: None,
            qr_tex: None,
            show_qr_panel: false,
            qr_status,
            session_status,
            devices,
            connected_peers,
            send_queue: initial_send_files,
            send_mode,
            send_awaiting_result: false,
            send_awaiting_since: None,
            send_result_overlay: None,
            transfer: None,
            incoming_offers: Vec::new(),
            logs: VecDeque::from([format!(
                "小米互联轻量版 v{}（纯 Rust 原生协议）已启动",
                env!("CARGO_PKG_VERSION")
            )]),
            daemon,
            preview_mode,
            feature_hub_mode: if preview_step == Some(4) {
                true
            } else {
                feature_hub_mode
            },
            tray,
            tray_state_mode,
            allow_quit: false,
            last_window_h: initial_h,
            last_outer_pos: None,
            pos_dirty_at: None,
            show_devices_modal: false,
            show_logs_modal: false,
            show_diagnostics_modal: preview_step == Some(4),
            diag_report: (preview_step == Some(4)).then(diagnostics::demo_report),
            diag_rx: None,
            diag_deadline: None,
            diag_timed_out: false,
            diag_copied: false,
            path_text,
            dir_presets,
            dir_exists,
            dir_check_rx,
            dir_check_gen,
            dir_check_due_at: None,
            dir_check_started_at,
            rounded_applied: false,
            window_visible,
        }
    }

    fn navigate(&mut self, ctx: &egui::Context, next: Screen, hub_mode: bool) {
        self.screen = next;
        self.feature_hub_mode = hub_mode;
        self.show_devices_modal = false;
        self.show_logs_modal = false;
        self.show_diagnostics_modal = false;
        let h = match next {
            Screen::SendFiles => self.send_mode.window_height(),
            other => other.window_height(),
        };
        if (self.last_window_h - h).abs() > 1.0 {
            self.last_window_h = h;
            ctx.send_viewport_cmd(ViewportCommand::InnerSize(Vec2::new(WIN_W, h)));
        }
    }

    fn sync_window_height(&mut self, ctx: &egui::Context, h: f32) {
        if (self.last_window_h - h).abs() > 1.0 {
            self.last_window_h = h;
            ctx.send_viewport_cmd(ViewportCommand::InnerSize(Vec2::new(WIN_W, h)));
        }
    }

    fn record_window_pos(&mut self, ctx: &egui::Context) {
        if self.preview_mode {
            return;
        }
        if let Some(rect) = ctx.input(|i| i.viewport().outer_rect) {
            let p = [rect.min.x, rect.min.y];
            if !p[0].is_finite() || !p[1].is_finite() {
                return;
            }
            let moved = self
                .last_outer_pos
                .is_none_or(|prev| (prev[0] - p[0]).abs() > 1.5 || (prev[1] - p[1]).abs() > 1.5);
            if moved {
                self.last_outer_pos = Some(p);
                if self.screen == Screen::SendFiles {
                    self.config.send_window_pos = Some(p);
                } else {
                    self.config.settings_window_pos = Some(p);
                }
                self.pos_dirty_at = Some(std::time::Instant::now());
            }
        }
    }

    fn persist_window_pos_sync(&mut self, ctx: &egui::Context) {
        if self.preview_mode {
            return;
        }
        self.record_window_pos(ctx);
        if self.pos_dirty_at.take().is_some()
            && let Some(pos) = self.last_outer_pos
        {
            let is_send = self.screen == Screen::SendFiles;
            if let Some(d) = &self.daemon {
                let _ =
                    d.tx.try_send(DaemonCommand::UpdateWindowPos { is_send, pos });
            } else {
                let _ = AppConfig::save_window_pos(is_send, pos);
            }
        }
    }

    fn start_diagnostics(&mut self, ctx: &egui::Context) {
        if self.diag_rx.is_some() {
            return;
        }
        self.diag_report = None;
        self.diag_copied = false;
        self.diag_timed_out = false;
        let cfg = self.config.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let ctx_wake = ctx.clone();
        match std::thread::Builder::new()
            .name("mi-diagnostics".into())
            .spawn(move || {
                let report = diagnostics::run_diagnostics(&cfg);
                let _ = tx.send(report);
                ctx_wake.request_repaint();
            }) {
            Ok(_) => {
                self.diag_rx = Some(rx);
                self.diag_deadline = Some(std::time::Instant::now() + DIAG_TIMEOUT);
            }
            Err(err) => {
                self.diag_deadline = None;
                tracing::warn!("failed to spawn diagnostics thread: {err}");
            }
        }
    }

    fn poll_diagnostics(&mut self, ctx: &egui::Context) {
        let Some(rx) = self.diag_rx.as_ref() else {
            return;
        };
        match rx.try_recv() {
            Ok(report) => {
                self.diag_report = Some(report);
                self.diag_rx = None;
                self.diag_deadline = None;
                self.diag_timed_out = false;
                ctx.request_repaint();
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => {
                if self
                    .diag_deadline
                    .is_some_and(|d| std::time::Instant::now() >= d)
                {
                    tracing::warn!("diagnostics timed out after {}s", DIAG_TIMEOUT.as_secs());
                    self.diag_rx = None;
                    self.diag_deadline = None;
                    self.diag_timed_out = true;
                    ctx.request_repaint();
                } else {
                    ctx.request_repaint_after(std::time::Duration::from_millis(120));
                }
            }
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                self.diag_rx = None;
                self.diag_deadline = None;
            }
        }
    }

    fn spawn_dir_exists_check(&mut self, ctx: &egui::Context, path: PathBuf) {
        if self.preview_mode {
            return;
        }
        self.dir_check_gen = self.dir_check_gen.wrapping_add(1);
        let check_gen = self.dir_check_gen;
        let (tx, rx) = std::sync::mpsc::channel();
        let ctx_wake = ctx.clone();
        if std::thread::Builder::new()
            .name("mi-dir-check".into())
            .spawn(move || {
                let exists = path.exists();
                let _ = tx.send((check_gen, exists));
                ctx_wake.request_repaint();
            })
            .is_ok()
        {
            self.dir_check_rx = Some(rx);
            self.dir_check_started_at = Some(std::time::Instant::now());
        }
    }

    fn schedule_dir_exists_check(&mut self, ctx: &egui::Context, delay_ms: u64) {
        if self.preview_mode {
            return;
        }
        if delay_ms == 0 {
            self.dir_check_due_at = None;
            let path = self.config.receive_dir.clone();
            self.spawn_dir_exists_check(ctx, path);
        } else {
            self.dir_check_due_at =
                Some(std::time::Instant::now() + std::time::Duration::from_millis(delay_ms));
            ctx.request_repaint_after(std::time::Duration::from_millis(delay_ms));
        }
    }

    fn poll_dir_exists_check(&mut self, ctx: &egui::Context) {
        if let Some(due) = self.dir_check_due_at {
            if std::time::Instant::now() >= due {
                self.dir_check_due_at = None;
                let path = self.config.receive_dir.clone();
                self.spawn_dir_exists_check(ctx, path);
            } else {
                let wait = due.saturating_duration_since(std::time::Instant::now());
                ctx.request_repaint_after(wait);
            }
        }
        let Some(rx) = self.dir_check_rx.as_ref() else {
            return;
        };
        match rx.try_recv() {
            Ok((check_gen, exists)) => {
                if check_gen == self.dir_check_gen {
                    self.dir_exists = exists;
                    self.dir_check_rx = None;
                    self.dir_check_started_at = None;
                    ctx.request_repaint();
                }
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => {
                if self
                    .dir_check_started_at
                    .is_some_and(|t| t.elapsed() < std::time::Duration::from_secs(10))
                {
                    ctx.request_repaint_after(std::time::Duration::from_millis(120));
                }
            }
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                self.dir_check_rx = None;
                self.dir_check_started_at = None;
            }
        }
    }

    fn drain_events(&mut self, ctx: &egui::Context) {
        let Some(daemon) = &self.daemon else {
            return;
        };
        let mut pending_avatar: Option<PathBuf> = None;
        let mut daemon_disconnected = false;
        loop {
            let ev = match daemon.rx.try_recv() {
                Ok(ev) => ev,
                Err(std::sync::mpsc::TryRecvError::Empty) => break,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    daemon_disconnected = true;
                    break;
                }
            };
            match ev {
                DaemonEvent::AccountUpdated(rec) => {
                    pending_avatar = rec.as_ref().and_then(|r| r.avatar_path.clone());
                    handle_account_updated_send_state(
                        &mut self.send_awaiting_result,
                        &mut self.send_awaiting_since,
                    );
                    if rec.is_some() {
                        self.show_qr_panel = false;
                        // Release QR texture immediately after login (fixes AUDIT 1.3).
                        self.qr_tex = None;
                    }
                    self.account = rec;
                }
                DaemonEvent::QrReady { png_bytes } => {
                    if let Ok(img) = mi_core::common::decode_image_limited(&png_bytes) {
                        let rgba = img.to_rgba8();
                        let size = [rgba.width() as usize, rgba.height() as usize];
                        let color = egui::ColorImage::from_rgba_unmultiplied(size, rgba.as_raw());
                        self.qr_tex =
                            Some(ctx.load_texture("xiaomi-qr", color, TextureOptions::LINEAR));
                    }
                }
                DaemonEvent::QrStatus(s) => self.qr_status = s,
                DaemonEvent::DevicesUpdated(list) => self.devices = list,
                DaemonEvent::ConnectedPeersUpdated(keys) => self.connected_peers = keys,
                DaemonEvent::AppendSendFiles(paths) => {
                    if self.screen == Screen::SendFiles {
                        for p in paths {
                            if !self.send_queue.contains(&p) {
                                self.send_queue.push(p);
                            }
                        }
                    }
                }
                DaemonEvent::SessionState(s) => self.session_status = s,
                DaemonEvent::TransferUpdated(t) => {
                    if let Some(ref tr) = t {
                        let now = std::time::Instant::now();
                        if self.send_awaiting_result && !tr.done && tr.direction.starts_with("发送")
                        {
                            self.send_awaiting_since = Some(now);
                        }
                        if handle_terminal_send_transfer(
                            tr,
                            self.screen == Screen::SendFiles,
                            &mut self.send_awaiting_result,
                            &mut self.send_awaiting_since,
                            &mut self.send_queue,
                            &mut self.send_result_overlay,
                            now,
                        ) {
                            ctx.request_repaint_after(std::time::Duration::from_millis(80));
                        }
                    }
                    self.transfer = t;
                }
                DaemonEvent::IncomingOffers(offers) => {
                    if !offers.is_empty()
                        && self.incoming_offers.is_empty()
                        && self.screen != Screen::SendFiles
                    {
                        self.window_visible
                            .store(true, std::sync::atomic::Ordering::Release);
                        ctx.send_viewport_cmd(ViewportCommand::Visible(true));
                        ctx.send_viewport_cmd(ViewportCommand::Focus);
                    }
                    self.incoming_offers = offers;
                }
                DaemonEvent::ClipboardToast { .. } => {}
                DaemonEvent::Log(line) => {
                    self.logs.push_back(line);
                    while self.logs.len() > 120 {
                        self.logs.pop_front();
                    }
                }
            }
        }
        if daemon_disconnected {
            self.incoming_offers.clear();
        }
        if daemon_disconnected
            && handle_send_channel_disconnected(
                &mut self.send_awaiting_result,
                &mut self.send_awaiting_since,
                &mut self.send_result_overlay,
                std::time::Instant::now(),
            )
        {
            ctx.request_repaint_after(std::time::Duration::from_millis(80));
        }
        if let Some(path) = pending_avatar
            && self.avatar_loaded_path.as_ref() != Some(&path)
            && let Ok(bytes) = read_file_capped(&path, MAX_AVATAR_BYTES)
            && let Ok(img) = mi_core::common::decode_image_limited(&bytes)
        {
            let masked = make_circular_rgba(&img, 152);
            let color = egui::ColorImage::from_rgba_unmultiplied([152, 152], &masked);
            self.avatar_tex =
                Some(ctx.load_texture("xiaomi-avatar", color, TextureOptions::LINEAR));
            self.avatar_loaded_path = Some(path);
        }
    }

    fn save_config(&mut self, ctx: &egui::Context) {
        self.schedule_dir_exists_check(ctx, 0);
        if let Some(d) = &self.daemon {
            let _ =
                d.tx.try_send(DaemonCommand::UpdateConfig(self.config.clone()));
        } else if !self.preview_mode {
            let cfg = self.config.clone();
            std::thread::spawn(move || {
                let _ = cfg.save();
            });
        }
        let is_remote = self.daemon.as_ref().is_some_and(|d| d.is_remote_ipc);
        if !is_remote {
            if self.tray.is_none() && self.config.show_tray_icon && !self.preview_mode {
                self.tray_state_mode = self.config.tray_open_mode;
                let ctx_wake = ctx.clone();
                self.tray = AppTray::new(
                    Arc::new(move || ctx_wake.request_repaint()),
                    self.config.tray_open_mode,
                )
                .ok();
            } else if let Some(tray) = &self.tray {
                if self.tray_state_mode != self.config.tray_open_mode {
                    self.tray_state_mode = self.config.tray_open_mode;
                    tray.set_mode(self.config.tray_open_mode);
                }
                tray.set_visible(self.config.show_tray_icon);
            }
        }
    }

    fn close_or_hide(&mut self, ctx: &egui::Context) {
        self.persist_window_pos_sync(ctx);
        let is_remote = self.daemon.as_ref().is_some_and(|d| d.is_remote_ipc);
        if is_remote {
            // Exit GUI child process cleanly so OpenGL/CJK font/textures return to 0 MB!
            self.allow_quit = true;
            ctx.send_viewport_cmd(ViewportCommand::Close);
        } else if self.config.setup_completed && self.config.show_tray_icon && !self.allow_quit {
            self.window_visible
                .store(false, std::sync::atomic::Ordering::Release);
            ctx.send_viewport_cmd(ViewportCommand::Visible(false));
        } else {
            self.allow_quit = true;
            ctx.send_viewport_cmd(ViewportCommand::Close);
        }
    }

    fn render_header(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        frame: &eframe::Frame,
        width: f32,
    ) {
        let _ = frame;
        let subtitle = match self.screen {
            Screen::Login => format!("v{} · 轻量后台版", env!("CARGO_PKG_VERSION")),
            Screen::Settings if self.feature_hub_mode => {
                format!("v{} · 功能与设置", env!("CARGO_PKG_VERSION"))
            }
            Screen::Settings => format!("v{} · 偏好设置", env!("CARGO_PKG_VERSION")),
            Screen::Launch => format!("v{} · 启动运行", env!("CARGO_PKG_VERSION")),
            Screen::SendFiles => format!("v{} · 发送文件", env!("CARGO_PKG_VERSION")),
        };

        let (row_rect, _) = ui.allocate_exact_size(Vec2::new(width, 32.0), Sense::hover());

        // Close button rect on far right (never overlapped by drag handle!)
        let close_rect = Rect::from_min_size(
            Pos2::new(row_rect.right() - 28.0, row_rect.top() + 2.0),
            Vec2::splat(28.0),
        );
        // Entire top 56px strip (including outer margins) drags the window immediately on press!
        let drag_zone = Rect::from_min_max(Pos2::ZERO, Pos2::new(WIN_W, 56.0));
        let ptr_down_in_drag = ctx.input(|i| {
            i.pointer.primary_pressed()
                && i.pointer
                    .press_origin()
                    .is_some_and(|p| drag_zone.contains(p) && !close_rect.expand(4.0).contains(p))
        });
        if ptr_down_in_drag {
            #[cfg(target_os = "windows")]
            win32_window::begin_drag(frame);
            #[cfg(not(target_os = "windows"))]
            ctx.send_viewport_cmd(ViewportCommand::StartDrag);
        }

        // Title left
        ui.painter().text(
            Pos2::new(row_rect.left(), row_rect.center().y),
            Align2::LEFT_CENTER,
            "小米互联轻量版",
            FontId::proportional(19.0),
            TEXT_PRIMARY,
        );

        // Version subtitle right of title, left of close button
        ui.painter().text(
            Pos2::new(close_rect.left() - 10.0, row_rect.center().y + 1.0),
            Align2::RIGHT_CENTER,
            subtitle,
            FontId::proportional(12.0),
            TEXT_MUTED,
        );

        // Close × button
        let close_resp = ui.interact(close_rect, ui.id().with("header_close"), Sense::click());
        if close_resp.hovered() {
            ui.painter()
                .rect_filled(close_rect, CornerRadius::same(6), BTN_SOFT_BG);
        }
        let c = close_rect.center();
        let d = 4.8_f32;
        let stroke = Stroke::new(
            1.6_f32,
            if close_resp.hovered() {
                TEXT_PRIMARY
            } else {
                TEXT_MUTED
            },
        );
        ui.painter().line_segment(
            [Pos2::new(c.x - d, c.y - d), Pos2::new(c.x + d, c.y + d)],
            stroke,
        );
        ui.painter().line_segment(
            [Pos2::new(c.x + d, c.y - d), Pos2::new(c.x - d, c.y + d)],
            stroke,
        );
        if close_resp.clicked() {
            self.close_or_hide(ctx);
        }
    }

    fn render_step_bar(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, width: f32) {
        let (track, _) = ui.allocate_exact_size(Vec2::new(width, 32.0), Sense::hover());
        ui.painter()
            .rect_filled(track, CornerRadius::same(9), STEP_TRACK_BG);
        ui.painter().rect_stroke(
            track,
            CornerRadius::same(9),
            Stroke::new(1.0_f32, CARD_BORDER),
            StrokeKind::Inside,
        );

        let seg_w = (width - 8.0) / 3.0;
        let steps = [
            (Screen::Login, "1 账号登录", "● 账号登录"),
            (Screen::Settings, "2 偏好设置", "● 偏好设置"),
            (Screen::Launch, "3 启动运行", "3 启动运行"),
        ];
        let active_idx = match self.screen {
            Screen::Login => 0,
            Screen::Settings | Screen::SendFiles => 1,
            Screen::Launch => 2,
        };

        for (i, (target, label, done_label)) in steps.into_iter().enumerate() {
            let r = Rect::from_min_size(
                Pos2::new(track.left() + 4.0 + i as f32 * seg_w, track.top() + 3.0),
                Vec2::new(seg_w - 2.0, 26.0),
            );
            let is_active = i == active_idx;
            let is_done = i < active_idx;
            let bg = if is_active {
                BLUE
            } else if is_done {
                GREEN_BG
            } else {
                Color32::TRANSPARENT
            };
            let fg = if is_active {
                Color32::WHITE
            } else if is_done {
                GREEN_TEXT
            } else {
                TEXT_MUTED
            };
            if bg != Color32::TRANSPARENT {
                ui.painter().rect_filled(r, CornerRadius::same(7), bg);
            }
            let text = if is_done { done_label } else { label };
            ui.painter().text(
                r.center(),
                Align2::CENTER_CENTER,
                text,
                FontId::proportional(12.0),
                fg,
            );
            let resp = ui.interact(r, ui.id().with(("step_seg", i)), Sense::click());
            if resp.clicked() && target != self.screen {
                self.navigate(ctx, target, false);
            }
        }
    }

    fn render_login(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, width: f32) {
        self.render_step_bar(ui, ctx, width);
        ui.add_space(16.0);

        // Main centered soft card matching step-1-login.png (smoother rounded corners)
        let card_h = 264.0_f32;
        let (card_rect, _) = ui.allocate_exact_size(Vec2::new(width, card_h), Sense::hover());
        ui.painter()
            .rect_filled(card_rect, CornerRadius::same(18), CARD_BG);
        ui.painter().rect_stroke(
            card_rect,
            CornerRadius::same(18),
            Stroke::new(1.0_f32, CARD_BORDER),
            StrokeKind::Inside,
        );

        let child_rect = card_rect.shrink2(Vec2::new(20.0, 18.0));
        let mut child_ui = ui.new_child(
            egui::UiBuilder::new()
                .max_rect(child_rect)
                .layout(Layout::top_down(Align::Center)),
        );

        if let Some(acc) = self.account.clone()
            && !self.show_qr_panel
        {
            child_ui.add_space(10.0);
            let av_size = 76.0_f32;
            let (av_rect, _) = child_ui.allocate_exact_size(Vec2::splat(av_size), Sense::hover());
            if let Some(tex) = &self.avatar_tex {
                child_ui.painter().image(
                    tex.id(),
                    av_rect,
                    Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
                    Color32::WHITE,
                );
            } else {
                draw_default_avatar(&child_ui, av_rect);
            }
            child_ui.painter().circle_stroke(
                av_rect.center(),
                av_size * 0.5,
                Stroke::new(1.0_f32, CARD_BORDER),
            );

            child_ui.add_space(14.0);
            let name = acc.display_name();
            let galley = child_ui.painter().layout_no_wrap(
                name.clone(),
                FontId::proportional(19.0),
                TEXT_PRIMARY,
            );
            let row_w = 16.0 + galley.size().x;
            let (nr, _) = child_ui.allocate_exact_size(Vec2::new(row_w, 26.0), Sense::hover());
            child_ui
                .painter()
                .circle_filled(Pos2::new(nr.left() + 5.0, nr.center().y), 4.5, GREEN);
            child_ui.painter().galley(
                Pos2::new(nr.left() + 16.0, nr.center().y - galley.size().y * 0.5),
                galley,
                TEXT_PRIMARY,
            );

            child_ui.add_space(6.0);
            child_ui.label(
                RichText::new(format!("小米账号 ID：{} · 凭证就绪", acc.user_id))
                    .size(12.5)
                    .color(TEXT_MUTED),
            );

            child_ui.add_space(14.0);
            let pill_text = if self.devices.is_empty() {
                "纯 Rust 引擎就绪 · 剪贴板已开启".to_string()
            } else {
                format!(
                    "在线可互传设备：{} 台 · 剪贴板{}",
                    self.devices.len(),
                    if self.config.clipboard_sync_enabled {
                        "已开启"
                    } else {
                        "已关闭"
                    }
                )
            };
            let pill_rect = Rect::from_center_size(
                Pos2::new(child_rect.center().x, child_ui.cursor().top() + 14.0),
                Vec2::new((child_rect.width() - 28.0).min(276.0), 28.0),
            );
            child_ui.advance_cursor_after_rect(pill_rect);
            child_ui
                .painter()
                .rect_filled(pill_rect, CornerRadius::same(14), GREEN_BG);
            child_ui.painter().text(
                pill_rect.center(),
                Align2::CENTER_CENTER,
                pill_text,
                FontId::proportional(12.0),
                GREEN_TEXT,
            );
        } else {
            // QR Login panel (either logged out or user clicked "切换账号")
            if let Some(tex) = &self.qr_tex {
                let (qr_rect, _) = child_ui.allocate_exact_size(Vec2::splat(146.0), Sense::hover());
                child_ui.painter().rect_filled(
                    qr_rect.expand(4.0),
                    CornerRadius::same(8),
                    Color32::WHITE,
                );
                child_ui.painter().image(
                    tex.id(),
                    qr_rect,
                    Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
                    Color32::WHITE,
                );
            } else if self.preview_mode {
                draw_demo_qr(&mut child_ui, 146.0);
            } else {
                let (qr_rect, _) = child_ui.allocate_exact_size(Vec2::splat(134.0), Sense::hover());
                child_ui
                    .painter()
                    .rect_filled(qr_rect, CornerRadius::same(10), Color32::WHITE);
                child_ui.painter().rect_stroke(
                    qr_rect,
                    CornerRadius::same(10),
                    Stroke::new(1.0_f32, CARD_BORDER),
                    StrokeKind::Inside,
                );
                child_ui.painter().text(
                    qr_rect.center(),
                    Align2::CENTER_CENTER,
                    "点击下方按钮\n生成登录二维码",
                    FontId::proportional(12.0),
                    TEXT_MUTED,
                );
            }
            child_ui.add_space(10.0);
            child_ui.label(RichText::new(&self.qr_status).size(12.0).color(TEXT_MUTED));
            child_ui.add_space(10.0);
            if soft_button(
                &mut child_ui,
                "生成 / 刷新扫码二维码",
                Vec2::new(180.0, 32.0),
            )
            .clicked()
                && let Some(d) = &self.daemon
            {
                let _ = d.tx.try_send(DaemonCommand::StartQrLogin);
            }
        }

        // Centered quiet links: 切换账号 · 退出登录 · 刷新
        ui.add_space(16.0);
        if let Some(clicked) = centered_link_bar(ui, width, &["切换账号", "退出登录", "刷新"])
        {
            match clicked {
                0 => {
                    self.show_qr_panel = true;
                    if let Some(d) = &self.daemon {
                        let _ = d.tx.try_send(DaemonCommand::StartQrLogin);
                    }
                }
                1 => {
                    self.avatar_tex = None;
                    self.avatar_loaded_path = None;
                    self.show_qr_panel = false;
                    if let Some(d) = &self.daemon {
                        let _ = d.tx.try_send(DaemonCommand::Logout);
                    }
                }
                2 => {
                    if let Some(d) = &self.daemon {
                        let _ = d.tx.try_send(DaemonCommand::RefreshDevices);
                    }
                }
                _ => {}
            }
        }

        // Primary full-width CTA button
        ui.add_space(18.0);
        if primary_button(ui, "下一步：偏好设置 →", width, 46.0).clicked() {
            self.navigate(ctx, Screen::Settings, false);
        }

        ui.add_space(12.0);
        ui.allocate_ui_with_layout(
            Vec2::new(width, 20.0),
            Layout::top_down(Align::Center),
            |ui| {
                ui.label(
                    RichText::new("凭据保存在本机私有目录，零原厂依赖，不接触或上传任何密码")
                        .size(11.0)
                        .color(TEXT_MUTED),
                );
            },
        );
    }

    fn render_settings(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, width: f32) {
        if self.feature_hub_mode {
            // Compact account status chip matching step-2-settings.png
            let (chip_rect, _) = ui.allocate_exact_size(Vec2::new(width, 34.0), Sense::hover());
            ui.painter()
                .rect_filled(chip_rect, CornerRadius::same(10), CARD_BG);
            ui.painter().rect_stroke(
                chip_rect,
                CornerRadius::same(10),
                Stroke::new(1.0_f32, CARD_BORDER),
                StrokeKind::Inside,
            );
            let status_color = if self.account.is_some() {
                GREEN_TEXT
            } else {
                TEXT_MUTED
            };
            let status_text = match &self.account {
                Some(a) => format!("●  {}（已连接）", a.display_name()),
                None => "●  未登录小米账号".into(),
            };
            ui.painter().text(
                Pos2::new(chip_rect.left() + 14.0, chip_rect.center().y),
                Align2::LEFT_CENTER,
                status_text,
                FontId::proportional(12.5),
                status_color,
            );
            let link_rect = Rect::from_min_size(
                Pos2::new(chip_rect.right() - 102.0, chip_rect.top() + 3.0),
                Vec2::new(92.0, 28.0),
            );
            let link_resp = ui.interact(link_rect, ui.id().with("acct_link"), Sense::click());
            ui.painter().text(
                Pos2::new(link_rect.right(), link_rect.center().y),
                Align2::RIGHT_CENTER,
                "账号与登录 →",
                FontId::proportional(12.0),
                if link_resp.hovered() {
                    BLUE_HOVER
                } else {
                    BLUE_LINK
                },
            );
            if link_resp.clicked() {
                self.navigate(ctx, Screen::Login, false);
            }

            // Prominent Quick Send Files card inside Settings Hub
            ui.add_space(8.0);
            let (qcard, _) = ui.allocate_exact_size(Vec2::new(width, 48.0), Sense::hover());
            ui.painter().rect_filled(
                qcard,
                CornerRadius::same(14),
                Color32::from_rgb(239, 246, 255),
            );
            ui.painter().rect_stroke(
                qcard,
                CornerRadius::same(14),
                Stroke::new(1.0_f32, Color32::from_rgb(191, 219, 254)),
                StrokeKind::Inside,
            );
            ui.painter().text(
                Pos2::new(qcard.left() + 14.0, qcard.center().y - 7.0),
                Align2::LEFT_CENTER,
                "发送文件",
                FontId::proportional(13.0),
                TEXT_PRIMARY,
            );
            ui.painter().text(
                Pos2::new(qcard.left() + 14.0, qcard.center().y + 9.0),
                Align2::LEFT_CENTER,
                "唤起发送界面，拖拽或添加文件直发设备",
                FontId::proportional(11.0),
                TEXT_SECONDARY,
            );
            let send_btn = Rect::from_min_size(
                Pos2::new(qcard.right() - 86.0, qcard.center().y - 14.0),
                Vec2::new(72.0, 28.0),
            );
            let sb = ui.interact(send_btn, ui.id().with("hub_open_send"), Sense::click());
            ui.painter().rect_filled(
                send_btn,
                CornerRadius::same(8),
                if sb.hovered() { BLUE_HOVER } else { BLUE },
            );
            ui.painter().text(
                send_btn.center(),
                Align2::CENTER_CENTER,
                "发文件",
                FontId::proportional(12.5),
                Color32::WHITE,
            );
            if sb.clicked() {
                if self.daemon.as_ref().is_some_and(|d| d.is_remote_ipc) {
                    crate::ipc::spawn_send_window(&[]);
                } else {
                    self.send_mode = SendUiMode::InApp;
                    self.navigate(ctx, Screen::SendFiles, true);
                    if let Some(d) = &self.daemon {
                        let _ = d.tx.try_send(DaemonCommand::RefreshDevices);
                    }
                }
            }
        } else {
            self.render_step_bar(ui, ctx, width);
        }

        ui.add_space(8.0);

        // Card 1: 接收文件存储位置 (exact fixed geometry, zero clipping!)
        let card1_h = 114.0_f32;
        let (c1, _) = ui.allocate_exact_size(Vec2::new(width, card1_h), Sense::hover());
        ui.painter()
            .rect_filled(c1, CornerRadius::same(16), CARD_BG);
        ui.painter().rect_stroke(
            c1,
            CornerRadius::same(16),
            Stroke::new(1.0_f32, CARD_BORDER),
            StrokeKind::Inside,
        );
        let pad = 14.0_f32;
        let inner_w = width - pad * 2.0;

        // Top row of card 1
        ui.painter().text(
            Pos2::new(c1.left() + pad, c1.top() + 18.0),
            Align2::LEFT_CENTER,
            "接收文件存储位置",
            FontId::proportional(13.0),
            TEXT_PRIMARY,
        );
        let open_rect = Rect::from_min_size(
            Pos2::new(c1.right() - pad - 60.0, c1.top() + 6.0),
            Vec2::new(60.0, 24.0),
        );
        let open_resp = ui.interact(open_rect, ui.id().with("open_dir_lnk"), Sense::click());
        ui.painter().text(
            Pos2::new(open_rect.right(), open_rect.center().y),
            Align2::RIGHT_CENTER,
            "打开目录",
            FontId::proportional(12.0),
            if open_resp.hovered() {
                BLUE_HOVER
            } else {
                BLUE_LINK
            },
        );
        if open_resp.clicked() {
            let _ = std::fs::create_dir_all(&self.config.receive_dir);
            let _ = open::that(&self.config.receive_dir);
        }

        // Input + Browse row
        let browse_w = 72.0_f32;
        let input_w = inner_w - browse_w - 8.0;
        let input_rect = Rect::from_min_size(
            Pos2::new(c1.left() + pad, c1.top() + 34.0),
            Vec2::new(input_w, 30.0),
        );
        let mut edit_ui = ui.new_child(egui::UiBuilder::new().max_rect(input_rect));
        let te = egui::TextEdit::singleline(&mut self.path_text)
            .desired_width(input_w)
            .font(FontId::proportional(12.0))
            .vertical_align(Align::Center)
            .margin(Margin::symmetric(10, 5));
        let te_resp = edit_ui.add_sized(Vec2::new(input_w, 30.0), te);
        if te_resp.changed() {
            self.config.receive_dir = PathBuf::from(&self.path_text);
            self.schedule_dir_exists_check(ctx, 250);
        }
        if te_resp.lost_focus() {
            let typed = PathBuf::from(&self.path_text);
            if self.config.receive_dir != typed {
                self.config.receive_dir = typed;
            }
            self.save_config(ctx);
        }

        let browse_rect = Rect::from_min_size(
            Pos2::new(input_rect.right() + 8.0, c1.top() + 34.0),
            Vec2::new(browse_w, 30.0),
        );
        if paint_soft_button(ui, browse_rect, "浏览...", "btn_browse_dir").clicked()
            && let Some(dir) = rfd::FileDialog::new().pick_folder()
        {
            self.path_text = dir.display().to_string();
            self.config.receive_dir = dir;
            self.save_config(ctx);
        }

        // Exists hint (cached — zero per-frame disk I/O!)
        let exists = self.dir_exists;
        ui.painter().text(
            Pos2::new(c1.left() + pad, c1.top() + 73.0),
            Align2::LEFT_CENTER,
            if exists {
                "● 目录已存在，后续新功能将统一收纳于本页"
            } else {
                "• 目录暂不存在，接收文件时会自动创建"
            },
            FontId::proportional(10.8),
            if exists { GREEN_TEXT } else { AMBER },
        );

        // 4 Quick Preset Buttons (cached once at startup)
        let presets = self.dir_presets.clone();
        let gap = 6.0_f32;
        let pw = (inner_w - gap * 3.0) / 4.0;
        for (i, (label, path)) in presets.into_iter().enumerate() {
            let pr = Rect::from_min_size(
                Pos2::new(c1.left() + pad + i as f32 * (pw + gap), c1.top() + 84.0),
                Vec2::new(pw, 22.0),
            );
            if paint_preset_button(ui, pr, label, ("preset_dir", i)).clicked() {
                self.path_text = path.display().to_string();
                self.config.receive_dir = path;
                self.save_config(ctx);
            }
        }

        ui.add_space(8.0);

        // Card 2: 5 Feature toggles (includes Clipboard Sync Toast Popup toggle)
        let row_h = 42.0_f32;
        let mut dirty = false;
        let (c2, _) = ui.allocate_exact_size(Vec2::new(width, row_h * 5.0 + 4.0), Sense::hover());
        ui.painter()
            .rect_filled(c2, CornerRadius::same(16), CARD_BG);
        ui.painter().rect_stroke(
            c2,
            CornerRadius::same(16),
            Stroke::new(1.0_f32, CARD_BORDER),
            StrokeKind::Inside,
        );
        let feat_rows: [(&str, &str, &mut bool, &str); 5] = [
            (
                "跨设备剪贴板同步",
                "文字、图片双向同步（实时生效）",
                &mut self.config.clipboard_sync_enabled,
                "tg_clip",
            ),
            (
                "显示剪贴板同步提示",
                "剪贴板收发时在右下角短暂弹出圆角提示",
                &mut self.config.show_clipboard_popup,
                "tg_clip_popup",
            ),
            (
                "自动接收来文件",
                "免确认弹窗，收到发送请求后直接接收",
                &mut self.config.auto_accept_incoming,
                "tg_auto_acc",
            ),
            (
                "显示传输进度悬浮窗",
                "收发文件时在右下角显示圆角进度卡片",
                &mut self.config.show_transfer_popup,
                "tg_popup",
            ),
            (
                "接收完成后打开目录",
                "单批接收完成自动弹出保存文件夹",
                &mut self.config.auto_open_folder_on_receive,
                "tg_open_dir",
            ),
        ];
        for (i, (title, sub, val, id)) in feat_rows.into_iter().enumerate() {
            let y = c2.top() + 2.0 + i as f32 * row_h;
            let r = Rect::from_min_size(Pos2::new(c2.left(), y), Vec2::new(width, row_h));
            if i > 0 {
                ui.painter().line_segment(
                    [
                        Pos2::new(r.left() + pad, r.top()),
                        Pos2::new(r.right() - pad, r.top()),
                    ],
                    Stroke::new(1.0_f32, DIVIDER),
                );
            }
            dirty |= paint_toggle_row(ui, r, pad, title, sub, val, id);
        }

        ui.add_space(8.0);

        // Card 3: 3 System toggles + Tray icon open mode sliding switch
        let (c3, _) = ui.allocate_exact_size(Vec2::new(width, row_h * 4.0 + 4.0), Sense::hover());
        ui.painter()
            .rect_filled(c3, CornerRadius::same(16), CARD_BG);
        ui.painter().rect_stroke(
            c3,
            CornerRadius::same(16),
            Stroke::new(1.0_f32, CARD_BORDER),
            StrokeKind::Inside,
        );
        let sys_rows: [(&str, &str, &mut bool, &str); 3] = [
            (
                "开机自动启动",
                "登录系统后后台静默运行（默认开启）",
                &mut self.config.auto_start,
                "tg_autostart",
            ),
            (
                "在系统托盘显示图标",
                "隐藏后保留托盘入口以便随时唤起",
                &mut self.config.show_tray_icon,
                "tg_tray",
            ),
            (
                "右键菜单与「发送到」入口",
                "注册资源管理器「发送到」与「显示更多选项」发送项",
                &mut self.config.show_shell_menu,
                "tg_shell_menu",
            ),
        ];
        for (i, (title, sub, val, id)) in sys_rows.into_iter().enumerate() {
            let y = c3.top() + 2.0 + i as f32 * row_h;
            let r = Rect::from_min_size(Pos2::new(c3.left(), y), Vec2::new(width, row_h));
            if i > 0 {
                ui.painter().line_segment(
                    [
                        Pos2::new(r.left() + pad, r.top()),
                        Pos2::new(r.right() - pad, r.top()),
                    ],
                    Stroke::new(1.0_f32, DIVIDER),
                );
            }
            dirty |= paint_toggle_row(ui, r, pad, title, sub, val, id);
        }
        // Row 4: Tray open mode sliding segmented control (双击 / 右键)
        let mode_row = Rect::from_min_size(
            Pos2::new(c3.left(), c3.top() + 2.0 + 3.0 * row_h),
            Vec2::new(width, row_h),
        );
        ui.painter().line_segment(
            [
                Pos2::new(mode_row.left() + pad, mode_row.top()),
                Pos2::new(mode_row.right() - pad, mode_row.top()),
            ],
            Stroke::new(1.0_f32, DIVIDER),
        );
        dirty |= paint_tray_mode_row(ui, mode_row, pad, &mut self.config.tray_open_mode);
        if dirty {
            self.save_config(ctx);
        }

        // Caption + Primary CTA + Footer links
        ui.add_space(8.0);
        ui.allocate_ui_with_layout(
            Vec2::new(width, 14.0),
            Layout::top_down(Align::Center),
            |ui| {
                ui.label(
                    RichText::new("所有功能开关即时生效并自动保存")
                        .size(10.8)
                        .color(TEXT_MUTED),
                );
            },
        );

        ui.add_space(6.0);
        let cta_label = if self.feature_hub_mode {
            "保存并收起至后台"
        } else {
            "下一步：启动运行 →"
        };
        if primary_button(ui, cta_label, width, 40.0).clicked() {
            self.save_config(ctx);
            if self.feature_hub_mode {
                self.close_or_hide(ctx);
            } else {
                self.navigate(ctx, Screen::Launch, false);
            }
        }

        ui.add_space(8.0);
        if self.feature_hub_mode {
            if let Some(idx) = centered_link_bar(
                ui,
                width,
                &["局域网设备", "解析日志", "运行日志", "退出程序"],
            ) {
                match idx {
                    0 => {
                        self.show_devices_modal = true;
                        if let Some(d) = &self.daemon {
                            let _ = d.tx.try_send(DaemonCommand::RefreshDevices);
                        }
                    }
                    1 => {
                        self.start_diagnostics(ctx);
                        self.show_diagnostics_modal = true;
                    }
                    2 => self.show_logs_modal = true,
                    3 => {
                        self.persist_window_pos_sync(ctx);
                        if let Some(d) = &self.daemon {
                            d.send_shutdown_and_flush(std::time::Duration::from_millis(800));
                        }
                        self.allow_quit = true;
                        ctx.send_viewport_cmd(ViewportCommand::Close);
                    }
                    _ => {}
                }
            }
        } else if let Some(0) = centered_link_bar(ui, width, &["← 返回账号登录"]) {
            self.navigate(ctx, Screen::Login, false);
        }
    }

    fn render_launch(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, width: f32) {
        self.render_step_bar(ui, ctx, width);
        ui.add_space(20.0);

        // Centered green circle checkmark matching step-3-launch.png
        let (cr, _) = ui.allocate_exact_size(Vec2::new(width, 68.0), Sense::hover());
        let center = cr.center();
        ui.painter().circle_filled(center, 31.0, GREEN_BG);
        ui.painter()
            .circle_stroke(center, 31.0, Stroke::new(1.5_f32, GREEN_BORDER));
        let ck_stroke = Stroke::new(3.2_f32, GREEN_TEXT);
        ui.painter().line_segment(
            [
                Pos2::new(center.x - 11.0, center.y + 1.0),
                Pos2::new(center.x - 3.0, center.y + 9.0),
            ],
            ck_stroke,
        );
        ui.painter().line_segment(
            [
                Pos2::new(center.x - 3.0, center.y + 9.0),
                Pos2::new(center.x + 12.0, center.y - 8.0),
            ],
            ck_stroke,
        );

        ui.add_space(10.0);
        ui.allocate_ui_with_layout(
            Vec2::new(width, 46.0),
            Layout::top_down(Align::Center),
            |ui| {
                ui.label(
                    RichText::new("准备就绪，启动轻量服务")
                        .size(19.0)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                ui.add_space(4.0);
                ui.label(
                    RichText::new("启动后关闭本窗口并静默驻留后台（实测约 ~22 MB）")
                        .size(12.0)
                        .color(TEXT_MUTED),
                );
            },
        );

        ui.add_space(14.0);

        // Summary card: 4 fixed rows with clipped/elided values (ZERO overlap!)
        let row_h = 37.0_f32;
        let (card, _) = ui.allocate_exact_size(Vec2::new(width, row_h * 4.0 + 4.0), Sense::hover());
        ui.painter()
            .rect_filled(card, CornerRadius::same(16), CARD_BG);
        ui.painter().rect_stroke(
            card,
            CornerRadius::same(16),
            Stroke::new(1.0_f32, CARD_BORDER),
            StrokeKind::Inside,
        );
        let pad = 16.0_f32;
        let acc_label = self
            .account
            .as_ref()
            .map(|a| a.display_name())
            .unwrap_or_else(|| "未登录".into());
        let dir_label = ellipsize_path(&self.config.receive_dir.display().to_string(), 30);
        let tray_label = format!(
            "{} · {}",
            if self.config.auto_start {
                "自启开启"
            } else {
                "自启关闭"
            },
            if self.config.show_tray_icon {
                "托盘显示"
            } else {
                "托盘隐藏"
            }
        );
        let engine_label = if self.devices.is_empty() {
            "纯 Rust 就绪 · 等待设备发现".to_string()
        } else {
            format!("纯 Rust 就绪 · 在线 {} 台设备", self.devices.len())
        };
        let rows = [
            ("登录账号", acc_label, TEXT_PRIMARY),
            ("接收目录", dir_label, TEXT_PRIMARY),
            ("启动与托盘", tray_label, TEXT_PRIMARY),
            ("独立引擎", engine_label, GREEN_TEXT),
        ];
        for (i, (k, v, vc)) in rows.into_iter().enumerate() {
            let y = card.top() + 2.0 + i as f32 * row_h;
            let r = Rect::from_min_size(Pos2::new(card.left(), y), Vec2::new(width, row_h));
            if i > 0 {
                ui.painter().line_segment(
                    [
                        Pos2::new(r.left() + pad, r.top()),
                        Pos2::new(r.right() - pad, r.top()),
                    ],
                    Stroke::new(1.0_f32, DIVIDER),
                );
            }
            ui.painter().text(
                Pos2::new(r.left() + pad, r.center().y),
                Align2::LEFT_CENTER,
                k,
                FontId::proportional(12.5),
                TEXT_MUTED,
            );
            ui.painter().text(
                Pos2::new(r.right() - pad, r.center().y),
                Align2::RIGHT_CENTER,
                v,
                FontId::proportional(12.5),
                vc,
            );
        }

        ui.add_space(16.0);
        ui.allocate_ui_with_layout(
            Vec2::new(width, 20.0),
            Layout::top_down(Align::Center),
            |ui| {
                ui.label(
                    RichText::new("● 零原厂依赖 · 跨设备剪贴板同步将一并启动")
                        .size(12.0)
                        .color(GREEN_TEXT),
                );
            },
        );

        ui.add_space(14.0);
        if primary_button(ui, "启动服务并关闭窗口", width, 46.0).clicked() {
            self.config.setup_completed = true;
            self.save_config(ctx);
            if let Some(d) = &self.daemon {
                let _ = d.tx.try_send(DaemonCommand::StartService);
            }
            self.feature_hub_mode = true;
            self.screen = Screen::Settings;
            self.close_or_hide(ctx);
        }

        ui.add_space(12.0);
        if let Some(0) = centered_link_bar(ui, width, &["← 返回偏好设置"]) {
            self.navigate(ctx, Screen::Settings, false);
        }
    }

    fn render_send_files(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, width: f32) {
        // 1. Check 2-second full-window completion overlay (Blue ✓ or Red ✕).
        if let Some((success, detail, expires_at)) = self.send_result_overlay.clone() {
            if std::time::Instant::now() >= expires_at {
                self.send_result_overlay = None;
                self.transfer = None;
                if self.send_mode == SendUiMode::ContextMenu {
                    self.send_mode = SendUiMode::InApp;
                    self.sync_window_height(ctx, self.send_mode.window_height());
                }
            } else {
                ctx.request_repaint_after(std::time::Duration::from_millis(80));
                let avail_h = (self.last_window_h - 86.0).max(240.0);
                let (box_rect, _) =
                    ui.allocate_exact_size(Vec2::new(width, avail_h), Sense::hover());
                let center = Pos2::new(box_rect.center().x, box_rect.center().y - 22.0);
                let r = 46.0_f32;
                let circle_color = if success { BLUE } else { RED };
                ui.painter().circle_filled(center, r, circle_color);
                let st = Stroke::new(5.5_f32, Color32::WHITE);
                if success {
                    ui.painter().line_segment(
                        [
                            Pos2::new(center.x - 18.0, center.y + 1.0),
                            Pos2::new(center.x - 5.0, center.y + 14.0),
                        ],
                        st,
                    );
                    ui.painter().line_segment(
                        [
                            Pos2::new(center.x - 5.0, center.y + 14.0),
                            Pos2::new(center.x + 20.0, center.y - 13.0),
                        ],
                        st,
                    );
                } else {
                    ui.painter().line_segment(
                        [
                            Pos2::new(center.x - 15.0, center.y - 15.0),
                            Pos2::new(center.x + 15.0, center.y + 15.0),
                        ],
                        st,
                    );
                    ui.painter().line_segment(
                        [
                            Pos2::new(center.x + 15.0, center.y - 15.0),
                            Pos2::new(center.x - 15.0, center.y + 15.0),
                        ],
                        st,
                    );
                }
                ui.painter().text(
                    Pos2::new(center.x, center.y + r + 24.0),
                    Align2::CENTER_CENTER,
                    if success {
                        "发送成功"
                    } else {
                        "发送失败"
                    },
                    FontId::proportional(19.0),
                    TEXT_PRIMARY,
                );
                let sub = if detail.is_empty() {
                    if success {
                        "文件已发送至对方设备".to_string()
                    } else {
                        "请稍后重试或查看解析日志".to_string()
                    }
                } else {
                    ellipsize_path(&detail, 36)
                };
                ui.painter().text(
                    Pos2::new(center.x, center.y + r + 48.0),
                    Align2::CENTER_CENTER,
                    sub,
                    FontId::proportional(12.0),
                    TEXT_MUTED,
                );
                return;
            }
        }

        let is_ctx = self.send_mode == SendUiMode::ContextMenu;
        // Accept files/folders dragged directly from Explorer in InApp mode.
        if !is_ctx {
            let dropped: Vec<PathBuf> = ctx.input(|i| {
                i.raw
                    .dropped_files
                    .iter()
                    .filter_map(|f| f.path.clone())
                    .collect()
            });
            for p in dropped {
                if !self.send_queue.contains(&p) {
                    self.send_queue.push(p);
                }
            }
        }
        let hovering_drop = !is_ctx && ctx.input(|i| !i.raw.hovered_files.is_empty());

        let pad = 14.0_f32;
        let inner_w = width - pad * 2.0;

        // Card 1: compact file-name card (ContextMenu) OR full add/drag queue (InApp)
        if is_ctx {
            let card1_h = if self.send_queue.len() <= 1 {
                62.0
            } else {
                88.0
            };
            let (c1, _) = ui.allocate_exact_size(Vec2::new(width, card1_h), Sense::hover());
            ui.painter()
                .rect_filled(c1, CornerRadius::same(14), CARD_BG);
            ui.painter().rect_stroke(
                c1,
                CornerRadius::same(14),
                Stroke::new(1.0_f32, CARD_BORDER),
                StrokeKind::Inside,
            );
            let total_bytes: u64 = self
                .send_queue
                .iter()
                .filter_map(|p| {
                    std::fs::metadata(p)
                        .ok()
                        .filter(|m| m.is_file())
                        .map(|m| m.len())
                })
                .sum();
            let header = if self.send_queue.len() <= 1 {
                "当前文件".to_string()
            } else {
                format!(
                    "当前所选（{} 项 · {}）",
                    self.send_queue.len(),
                    crate::daemon::format_bytes(total_bytes)
                )
            };
            ui.painter().text(
                Pos2::new(c1.left() + pad, c1.top() + 18.0),
                Align2::LEFT_CENTER,
                header,
                FontId::proportional(11.5),
                TEXT_MUTED,
            );
            let body_y = c1.top() + 31.0;
            let body_h = card1_h - 38.0;
            let body_rect = Rect::from_min_size(
                Pos2::new(c1.left() + pad, body_y),
                Vec2::new(inner_w, body_h),
            );
            if self.send_queue.len() <= 1 {
                let (name, meta) = self
                    .send_queue
                    .first()
                    .map(|p| {
                        let n = p
                            .file_name()
                            .map(|x| x.to_string_lossy().into_owned())
                            .unwrap_or_else(|| p.display().to_string());
                        let m = match std::fs::metadata(p) {
                            Ok(md) if md.is_dir() => "文件夹".to_string(),
                            Ok(md) => crate::daemon::format_bytes(md.len()),
                            Err(_) => String::new(),
                        };
                        (n, m)
                    })
                    .unwrap_or_else(|| ("未选择文件".into(), String::new()));
                ui.painter().text(
                    Pos2::new(body_rect.left(), body_rect.center().y),
                    Align2::LEFT_CENTER,
                    ellipsize_path(&name, 30),
                    FontId::proportional(13.5),
                    TEXT_PRIMARY,
                );
                if !meta.is_empty() {
                    ui.painter().text(
                        Pos2::new(body_rect.right(), body_rect.center().y),
                        Align2::RIGHT_CENTER,
                        meta,
                        FontId::proportional(11.5),
                        TEXT_MUTED,
                    );
                }
            } else {
                let mut list_ui = ui.new_child(egui::UiBuilder::new().max_rect(body_rect));
                egui::ScrollArea::vertical()
                    .id_salt("ctx_send_scroll")
                    .max_height(body_h)
                    .show(&mut list_ui, |ui| {
                        for path in &self.send_queue {
                            let name = path
                                .file_name()
                                .map(|n| n.to_string_lossy().into_owned())
                                .unwrap_or_else(|| path.display().to_string());
                            let meta = match std::fs::metadata(path) {
                                Ok(md) if md.is_dir() => "文件夹".to_string(),
                                Ok(md) => crate::daemon::format_bytes(md.len()),
                                Err(_) => String::new(),
                            };
                            let (rr, _) = ui.allocate_exact_size(
                                Vec2::new(inner_w - 6.0, 21.0),
                                Sense::hover(),
                            );
                            ui.painter().text(
                                Pos2::new(rr.left(), rr.center().y),
                                Align2::LEFT_CENTER,
                                ellipsize_path(&name, 30),
                                FontId::proportional(12.5),
                                TEXT_PRIMARY,
                            );
                            if !meta.is_empty() {
                                ui.painter().text(
                                    Pos2::new(rr.right(), rr.center().y),
                                    Align2::RIGHT_CENTER,
                                    meta,
                                    FontId::proportional(11.0),
                                    TEXT_MUTED,
                                );
                            }
                        }
                    });
            }
        } else {
            let card1_h = 154.0_f32;
            let (c1, _) = ui.allocate_exact_size(Vec2::new(width, card1_h), Sense::hover());
            ui.painter().rect_filled(
                c1,
                CornerRadius::same(16),
                if hovering_drop {
                    Color32::from_rgb(239, 246, 255)
                } else {
                    CARD_BG
                },
            );
            ui.painter().rect_stroke(
                c1,
                CornerRadius::same(16),
                Stroke::new(
                    if hovering_drop { 1.6_f32 } else { 1.0_f32 },
                    if hovering_drop { BLUE } else { CARD_BORDER },
                ),
                StrokeKind::Inside,
            );

            let total_bytes: u64 = self
                .send_queue
                .iter()
                .filter_map(|p| {
                    std::fs::metadata(p)
                        .ok()
                        .filter(|m| m.is_file())
                        .map(|m| m.len())
                })
                .sum();
            let queue_title = if self.send_queue.is_empty() {
                "待发送文件".to_string()
            } else if total_bytes > 0 {
                format!(
                    "待发送文件（{} 项 · {}）",
                    self.send_queue.len(),
                    crate::daemon::format_bytes(total_bytes)
                )
            } else {
                format!("待发送文件（{} 项）", self.send_queue.len())
            };
            ui.painter().text(
                Pos2::new(c1.left() + pad, c1.top() + 20.0),
                Align2::LEFT_CENTER,
                queue_title,
                FontId::proportional(13.0),
                TEXT_PRIMARY,
            );

            let clear_rect = Rect::from_min_size(
                Pos2::new(c1.right() - pad - 42.0, c1.top() + 8.0),
                Vec2::new(42.0, 24.0),
            );
            if !self.send_queue.is_empty() {
                let cr = ui.interact(clear_rect, ui.id().with("send_clear"), Sense::click());
                ui.painter().text(
                    Pos2::new(clear_rect.right(), clear_rect.center().y),
                    Align2::RIGHT_CENTER,
                    "清空",
                    FontId::proportional(12.0),
                    if cr.hovered() { RED } else { TEXT_MUTED },
                );
                if cr.clicked() {
                    self.send_queue.clear();
                }
            }

            let list_rect = Rect::from_min_size(
                Pos2::new(c1.left() + pad, c1.top() + 36.0),
                Vec2::new(inner_w, 72.0),
            );
            if self.send_queue.is_empty() {
                ui.painter()
                    .rect_filled(list_rect, CornerRadius::same(10), Color32::WHITE);
                ui.painter().rect_stroke(
                    list_rect,
                    CornerRadius::same(10),
                    Stroke::new(1.0_f32, CARD_BORDER),
                    StrokeKind::Inside,
                );
                ui.painter().text(
                    list_rect.center(),
                    Align2::CENTER_CENTER,
                    "拖拽文件/文件夹到这里，或点击下方按钮添加",
                    FontId::proportional(12.0),
                    TEXT_MUTED,
                );
            } else {
                let mut list_ui = ui.new_child(egui::UiBuilder::new().max_rect(list_rect));
                let mut remove_idx: Option<usize> = None;
                egui::ScrollArea::vertical()
                    .id_salt("send_queue_scroll")
                    .max_height(72.0)
                    .show(&mut list_ui, |ui| {
                        for (idx, path) in self.send_queue.iter().enumerate() {
                            let name = path
                                .file_name()
                                .map(|n| n.to_string_lossy().into_owned())
                                .unwrap_or_else(|| path.display().to_string());
                            let meta_tag = match std::fs::metadata(path) {
                                Ok(m) if m.is_dir() => "文件夹".to_string(),
                                Ok(m) => crate::daemon::format_bytes(m.len()),
                                Err(_) => "预览".to_string(),
                            };
                            let (rr, _) = ui.allocate_exact_size(
                                Vec2::new(inner_w - 6.0, 22.0),
                                Sense::hover(),
                            );
                            ui.painter().text(
                                Pos2::new(rr.left() + 2.0, rr.center().y),
                                Align2::LEFT_CENTER,
                                ellipsize_path(&name, 30),
                                FontId::proportional(12.0),
                                TEXT_PRIMARY,
                            );
                            ui.painter().text(
                                Pos2::new(rr.right() - 22.0, rr.center().y),
                                Align2::RIGHT_CENTER,
                                meta_tag,
                                FontId::proportional(11.0),
                                TEXT_MUTED,
                            );
                            let x_rect = Rect::from_min_size(
                                Pos2::new(rr.right() - 18.0, rr.center().y - 9.0),
                                Vec2::splat(18.0),
                            );
                            let xr =
                                ui.interact(x_rect, ui.id().with(("rm_q", idx)), Sense::click());
                            ui.painter().text(
                                x_rect.center(),
                                Align2::CENTER_CENTER,
                                "×",
                                FontId::proportional(13.0),
                                if xr.hovered() { RED } else { TEXT_MUTED },
                            );
                            if xr.clicked() {
                                remove_idx = Some(idx);
                            }
                        }
                    });
                if let Some(i) = remove_idx {
                    self.send_queue.remove(i);
                }
            }

            let btn_w = (inner_w - 8.0) * 0.5;
            let add_f_rect = Rect::from_min_size(
                Pos2::new(c1.left() + pad, c1.top() + 115.0),
                Vec2::new(btn_w, 28.0),
            );
            if paint_soft_button(ui, add_f_rect, "添加文件...", "btn_add_files").clicked()
                && let Some(files) = rfd::FileDialog::new().pick_files()
            {
                for p in files {
                    if !self.send_queue.contains(&p) {
                        self.send_queue.push(p);
                    }
                }
            }
            let add_d_rect = Rect::from_min_size(
                Pos2::new(add_f_rect.right() + 8.0, c1.top() + 115.0),
                Vec2::new(btn_w, 28.0),
            );
            if paint_soft_button(ui, add_d_rect, "添加文件夹...", "btn_add_folder").clicked()
                && let Some(dir) = rfd::FileDialog::new().pick_folder()
                && !self.send_queue.contains(&dir)
            {
                self.send_queue.push(dir);
            }
        }

        ui.add_space(10.0);

        // Card 2: Circular Device Orbs (click orb directly to send!)
        let card2_h = if is_ctx { 216.0_f32 } else { 196.0_f32 };
        let (c2, _) = ui.allocate_exact_size(Vec2::new(width, card2_h), Sense::hover());
        ui.painter()
            .rect_filled(c2, CornerRadius::same(16), CARD_BG);
        ui.painter().rect_stroke(
            c2,
            CornerRadius::same(16),
            Stroke::new(1.0_f32, CARD_BORDER),
            StrokeKind::Inside,
        );
        ui.painter().text(
            Pos2::new(c2.left() + pad, c2.top() + 20.0),
            Align2::LEFT_CENTER,
            if self.devices.is_empty() {
                "附近小米设备".to_string()
            } else {
                format!("点击设备发送（在线 {} 台）", self.devices.len())
            },
            FontId::proportional(13.0),
            TEXT_PRIMARY,
        );
        let refresh_rect = Rect::from_min_size(
            Pos2::new(c2.right() - pad - 56.0, c2.top() + 8.0),
            Vec2::new(56.0, 24.0),
        );
        let rf = ui.interact(
            refresh_rect,
            ui.id().with("send_refresh_dev"),
            Sense::click(),
        );
        ui.painter().text(
            Pos2::new(refresh_rect.right(), refresh_rect.center().y),
            Align2::RIGHT_CENTER,
            "刷新扫描",
            FontId::proportional(12.0),
            if rf.hovered() { BLUE_HOVER } else { BLUE_LINK },
        );
        if rf.clicked()
            && let Some(d) = &self.daemon
        {
            let _ = d.tx.try_send(DaemonCommand::RefreshDevices);
        }

        let orb_area = Rect::from_min_size(
            Pos2::new(c2.left() + pad, c2.top() + 40.0),
            Vec2::new(inner_w, card2_h - 52.0),
        );
        if self.devices.is_empty() {
            ui.painter().text(
                orb_area.center(),
                Align2::CENTER_CENTER,
                "暂未发现小米设备\n请确认手机/平板同一局域网并已开启互传",
                FontId::proportional(12.0),
                TEXT_MUTED,
            );
        } else {
            let devices = self.devices.clone();
            let can_send = !self.send_queue.is_empty() && !self.send_awaiting_result;
            let cols = 3usize.min(devices.len()).max(1);
            let scroll_inner_w = if devices.len() > 3 {
                inner_w - 10.0
            } else {
                inner_w
            };
            let cell_w = (scroll_inner_w / cols as f32).min(126.0);
            let row_h = 104.0_f32;
            let rows = devices.len().div_ceil(cols);
            let grid_h = rows as f32 * row_h;
            let top_pad = if rows == 1 {
                ((orb_area.height() - grid_h) * 0.5).max(4.0)
            } else {
                4.0
            };
            let content_h = top_pad + grid_h + 4.0;
            let mut orb_ui = ui.new_child(egui::UiBuilder::new().max_rect(orb_area));
            egui::ScrollArea::vertical()
                .id_salt("send_orb_scroll")
                .max_height(orb_area.height())
                .show(&mut orb_ui, |ui| {
                    let (grid_rect, _) = ui
                        .allocate_exact_size(Vec2::new(scroll_inner_w, content_h), Sense::hover());
                    for (r_idx, chunk) in devices.chunks(cols).enumerate() {
                        let y = grid_rect.top() + top_pad + r_idx as f32 * row_h;
                        let total_row_w = chunk.len() as f32 * cell_w;
                        let start_x = grid_rect.center().x - total_row_w * 0.5;
                        for (c_idx, ep) in chunk.iter().enumerate() {
                            let idx = r_idx * cols + c_idx;
                            let is_conn = self.connected_peers.contains(&(ep.ip, ep.port));
                            let cell_rect = Rect::from_min_size(
                                Pos2::new(start_x + c_idx as f32 * cell_w, y),
                                Vec2::new(cell_w, row_h),
                            );
                            let orb_center =
                                Pos2::new(cell_rect.center().x, cell_rect.top() + 38.0);
                            let orb_r = 31.0_f32;
                            let resp = ui
                                .interact(
                                    cell_rect,
                                    ui.id().with(("send_orb", idx)),
                                    Sense::click(),
                                )
                                .on_hover_text(if can_send {
                                    format!("点击发送至 {} ({})", ep.name, ep.ip)
                                } else if self.send_awaiting_result {
                                    "正在等待当前发送完成…".into()
                                } else {
                                    format!("请先添加文件（{}）", ep.name)
                                });

                            let bg = if resp.hovered() && can_send {
                                Color32::from_rgb(219, 234, 254)
                            } else if is_conn {
                                GREEN_BG
                            } else {
                                Color32::WHITE
                            };
                            let border = if resp.hovered() && can_send {
                                Stroke::new(2.0_f32, BLUE)
                            } else if is_conn {
                                Stroke::new(1.5_f32, GREEN_BORDER)
                            } else {
                                Stroke::new(1.2_f32, CARD_BORDER)
                            };
                            ui.painter().circle_filled(orb_center, orb_r, bg);
                            ui.painter().circle_stroke(orb_center, orb_r, border);

                            let icon_fg = if resp.hovered() && can_send {
                                BLUE
                            } else if is_conn {
                                GREEN_TEXT
                            } else {
                                TEXT_SECONDARY
                            };
                            draw_device_glyph(ui, orb_center, ep.device_type, icon_fg, 1.35);

                            // Subtle online dot on bottom-right edge of the orb
                            let dot_pos = Pos2::new(orb_center.x + 21.0, orb_center.y + 21.0);
                            ui.painter().circle_filled(dot_pos, 6.5, CARD_BG);
                            ui.painter().circle_filled(
                                dot_pos,
                                4.5,
                                if is_conn {
                                    GREEN
                                } else {
                                    Color32::from_rgb(148, 163, 184)
                                },
                            );

                            // Clean centered device label below orb
                            ui.painter().text(
                                Pos2::new(cell_rect.center().x, orb_center.y + orb_r + 16.0),
                                Align2::CENTER_CENTER,
                                ellipsize_orb_name(&ep.name, 11),
                                FontId::proportional(12.0),
                                if resp.hovered() && can_send {
                                    BLUE_HOVER
                                } else {
                                    TEXT_PRIMARY
                                },
                            );
                            if resp.clicked() && can_send {
                                if let Some(d) = &self.daemon {
                                    let ok =
                                        d.tx.try_send(DaemonCommand::SendFiles(
                                            ep.clone(),
                                            self.send_queue.clone(),
                                        ))
                                        .is_ok();
                                    handle_send_dispatch_result(
                                        ok,
                                        &mut self.send_awaiting_result,
                                        &mut self.send_awaiting_since,
                                        &mut self.send_result_overlay,
                                        std::time::Instant::now(),
                                    );
                                    if !ok {
                                        ctx.request_repaint_after(
                                            std::time::Duration::from_millis(80),
                                        );
                                    }
                                } else if self.preview_mode {
                                    self.send_awaiting_result = false;
                                    self.send_result_overlay = Some((
                                        true,
                                        format!("发送 → {}", ep.name),
                                        std::time::Instant::now()
                                            + std::time::Duration::from_secs(2),
                                    ));
                                    self.send_queue.clear();
                                    ctx.request_repaint_after(std::time::Duration::from_millis(80));
                                }
                            }
                        }
                    }
                });
        }

        // Inline subtle progress bar only while an active send is in flight.
        if let Some(tr) = &self.transfer
            && !tr.done
            && tr.direction.starts_with("发送")
        {
            ui.add_space(6.0);
            let ratio = (tr.transferred as f32 / tr.total.max(1) as f32).clamp(0.0, 1.0);
            let (pr, _) = ui.allocate_exact_size(Vec2::new(width, 24.0), Sense::hover());
            let bar =
                Rect::from_min_size(Pos2::new(pr.left(), pr.top() + 16.0), Vec2::new(width, 6.0));
            ui.painter()
                .rect_filled(bar, CornerRadius::same(3), STEP_TRACK_BG);
            if ratio > 0.01 {
                ui.painter().rect_filled(
                    Rect::from_min_size(bar.min, Vec2::new((width * ratio).max(6.0), 6.0)),
                    CornerRadius::same(3),
                    BLUE,
                );
            }
            ui.painter().text(
                Pos2::new(pr.center().x, pr.top() + 6.0),
                Align2::CENTER_CENTER,
                format!("{} · {}%", tr.status, (ratio * 100.0).round() as i32),
                FontId::proportional(10.5),
                TEXT_SECONDARY,
            );
        }

        if !is_ctx {
            ui.add_space(10.0);
            if let Some(idx) = centered_link_bar(ui, width, &["功能与设置", "解析日志"]) {
                match idx {
                    0 => {
                        if self.daemon.as_ref().is_some_and(|d| d.is_remote_ipc) {
                            crate::ipc::spawn_settings_window();
                        } else {
                            self.navigate(ctx, Screen::Settings, true);
                        }
                    }
                    1 => {
                        self.start_diagnostics(ctx);
                        self.show_diagnostics_modal = true;
                    }
                    _ => {}
                }
            }
        }

        // Subtle tiny NIC mode footnote at very bottom (replaces big card box).
        ui.add_space(6.0);
        ui.allocate_ui_with_layout(
            Vec2::new(width, 16.0),
            Layout::top_down(Align::Center),
            |ui| {
                ui.label(
                    RichText::new("物理网卡直连已开启 · 点击设备图标发送")
                        .size(10.5)
                        .color(TEXT_MUTED),
                );
            },
        );
    }

    fn render_modals(&mut self, ctx: &egui::Context) {
        if self.show_devices_modal || self.show_logs_modal || self.show_diagnostics_modal {
            egui::Area::new(egui::Id::new("modal_scrim"))
                .fixed_pos(Pos2::ZERO)
                .order(egui::Order::Middle)
                .interactable(true)
                .show(ctx, |ui| {
                    let rect = ctx.screen_rect();
                    ui.allocate_exact_size(rect.size(), Sense::click());
                    ui.painter().rect_filled(
                        rect,
                        CornerRadius::same(14),
                        Color32::from_rgba_unmultiplied(15, 23, 42, 42),
                    );
                });
        }
        if self.show_devices_modal {
            let mut open = true;
            egui::Window::new("局域网设备")
                .open(&mut open)
                .order(egui::Order::Foreground)
                .collapsible(false)
                .resizable(false)
                .fixed_size(Vec2::new(372.0, 260.0))
                .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(&self.session_status)
                                .size(12.0)
                                .color(TEXT_MUTED),
                        );
                        if soft_button(ui, "刷新扫描", Vec2::new(76.0, 26.0)).clicked()
                            && let Some(d) = &self.daemon
                        {
                            let _ = d.tx.try_send(DaemonCommand::RefreshDevices);
                        }
                    });
                    ui.separator();
                    if self.devices.is_empty() {
                        ui.label(
                            RichText::new(
                                "暂未发现设备，请确保与手机/平板同一局域网并登录同一小米账号。",
                            )
                            .size(12.0)
                            .color(TEXT_MUTED),
                        );
                    } else {
                        for ep in self.devices.clone() {
                            let is_conn = self.connected_peers.contains(&(ep.ip, ep.port));
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(format!(
                                        "● {} ({})",
                                        ep.name,
                                        if is_conn { "已连接" } else { "已发现" }
                                    ))
                                    .size(12.5)
                                    .color(if is_conn {
                                        GREEN_TEXT
                                    } else {
                                        TEXT_PRIMARY
                                    }),
                                );
                                if soft_button(ui, "连接", Vec2::new(48.0, 24.0)).clicked()
                                    && let Some(d) = &self.daemon
                                {
                                    let _ = d.tx.try_send(DaemonCommand::ConnectDevice(ep.clone()));
                                }
                                if soft_button(ui, "发送文件", Vec2::new(66.0, 24.0)).clicked()
                                {
                                    self.show_devices_modal = false;
                                    self.send_mode = SendUiMode::InApp;
                                    self.navigate(ctx, Screen::SendFiles, true);
                                }
                            });
                        }
                    }
                    if let Some(tr) = &self.transfer {
                        ui.separator();
                        let ratio =
                            (tr.transferred as f32 / tr.total.max(1) as f32).clamp(0.0, 1.0);
                        ui.label(
                            RichText::new(format!("{} · {}", tr.status, tr.filename))
                                .size(12.0)
                                .color(if tr.failed { RED } else { TEXT_PRIMARY }),
                        );
                        ui.add(egui::ProgressBar::new(ratio).fill(if tr.failed {
                            RED
                        } else {
                            BLUE
                        }));
                        if tr.failed
                            && soft_button(ui, "解析日志定位原因", Vec2::new(124.0, 26.0)).clicked()
                        {
                            self.show_devices_modal = false;
                            self.start_diagnostics(ctx);
                            self.show_diagnostics_modal = true;
                        }
                    }
                });
            if !open {
                self.show_devices_modal = false;
            }
        }
        if self.show_logs_modal {
            let mut open = true;
            egui::Window::new("运行日志")
                .open(&mut open)
                .order(egui::Order::Foreground)
                .collapsible(false)
                .resizable(false)
                .fixed_size(Vec2::new(388.0, 290.0))
                .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
                .show(ctx, |ui| {
                    egui::ScrollArea::vertical()
                        .max_height(206.0)
                        .show(ui, |ui| {
                            for line in self.logs.iter().rev() {
                                ui.label(RichText::new(line).size(11.5).color(TEXT_SECONDARY));
                            }
                        });
                    ui.separator();
                    ui.horizontal(|ui| {
                        if soft_button(ui, "解析日志", Vec2::new(84.0, 26.0)).clicked() {
                            self.show_logs_modal = false;
                            self.start_diagnostics(ctx);
                            self.show_diagnostics_modal = true;
                        }
                        if ui.link("打开日志目录").clicked() {
                            let _ = std::fs::create_dir_all(paths::logs_dir());
                            let _ = open::that(paths::logs_dir());
                        }
                    });
                });
            if !open {
                self.show_logs_modal = false;
            }
        }
        if self.show_diagnostics_modal {
            let mut open = true;
            egui::Window::new("日志诊断与反馈")
                .open(&mut open)
                .order(egui::Order::Foreground)
                .collapsible(false)
                .resizable(false)
                .fixed_size(Vec2::new(408.0, 440.0))
                .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
                .show(ctx, |ui| {
                    let mut reanalyze = false;
                    let mut copy_md: Option<String> = None;
                    if self.diag_report.is_none() {
                        ui.add_space(120.0);
                        ui.vertical_centered(|ui| {
                            if self.diag_rx.is_some() {
                                ui.add(egui::Spinner::new().size(24.0).color(BLUE));
                                ui.add_space(10.0);
                                ui.label(
                                    RichText::new("正在后台分析日志与网络环境，请稍候…")
                                        .size(12.5)
                                        .color(TEXT_SECONDARY),
                                );
                            } else {
                                let msg = if self.diag_timed_out {
                                    "日志诊断超时（15 秒），请点击重试。"
                                } else {
                                    "未能生成诊断报告，请重试。"
                                };
                                ui.label(RichText::new(msg).size(12.5).color(TEXT_SECONDARY));
                                ui.add_space(10.0);
                                if soft_button(ui, "重新解析", Vec2::new(88.0, 28.0)).clicked() {
                                    reanalyze = true;
                                }
                            }
                        });
                    }
                    if let Some(report) = &self.diag_report {
                        let (badge_bg, badge_fg) = match report.overall {
                            Severity::Ok => (GREEN_BG, GREEN_TEXT),
                            Severity::Warn => (Color32::from_rgb(254, 243, 199), AMBER),
                            Severity::Error => (Color32::from_rgb(254, 226, 226), RED),
                        };
                        ui.horizontal(|ui| {
                            Frame::new()
                                .fill(badge_bg)
                                .corner_radius(CornerRadius::same(10))
                                .inner_margin(Margin::symmetric(10, 4))
                                .show(ui, |ui| {
                                    ui.label(
                                        RichText::new(report.overall_label())
                                            .size(12.0)
                                            .strong()
                                            .color(badge_fg),
                                    );
                                });
                            ui.label(
                                RichText::new(format!(
                                    "扫描 {} 行 · {} KB",
                                    report.stats.lines_scanned,
                                    report.log_size_bytes / 1024
                                ))
                                .size(11.5)
                                .color(TEXT_MUTED),
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if soft_button(ui, "重新解析", Vec2::new(72.0, 26.0)).clicked() {
                                    reanalyze = true;
                                }
                            });
                        });
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new(format!(
                                "发现设备 {} · 建连 {} · 成功 {} · 失败 {} · 36018: {} · 超时 {}",
                                report.stats.discovered_events,
                                report.stats.sessions_connected,
                                report.stats.transfers_completed,
                                report.stats.transfers_failed,
                                report.stats.code_36018_count,
                                report.stats.tcp_timeout_count,
                            ))
                            .size(11.0)
                            .color(TEXT_SECONDARY),
                        );
                        ui.separator();
                        egui::ScrollArea::vertical().max_height(266.0).show(ui, |ui| {
                            if report.issues.is_empty() {
                                Frame::new()
                                    .fill(GREEN_BG)
                                    .stroke(Stroke::new(1.0_f32, GREEN_BORDER))
                                    .corner_radius(CornerRadius::same(12))
                                    .inner_margin(Margin::same(12))
                                    .show(ui, |ui| {
                                        ui.set_width(ui.available_width());
                                        ui.label(
                                            RichText::new("近期日志未检测到典型传输错误。")
                                                .size(12.5)
                                                .strong()
                                                .color(GREEN_TEXT),
                                        );
                                        ui.label(
                                            RichText::new("如刚刚传输失败，请先复现一次后点击右上角「重新解析」。")
                                                .size(11.5)
                                                .color(TEXT_SECONDARY),
                                        );
                                    });
                            } else {
                                for issue in &report.issues {
                                    let (bg, border, title_fg) = match issue.severity {
                                        Severity::Error => (
                                            Color32::from_rgb(254, 242, 242),
                                            Color32::from_rgb(254, 202, 202),
                                            RED,
                                        ),
                                        Severity::Warn => (
                                            Color32::from_rgb(255, 251, 235),
                                            Color32::from_rgb(253, 230, 138),
                                            AMBER,
                                        ),
                                        Severity::Ok => (GREEN_BG, GREEN_BORDER, GREEN_TEXT),
                                    };
                                    Frame::new()
                                        .fill(bg)
                                        .stroke(Stroke::new(1.0_f32, border))
                                        .corner_radius(CornerRadius::same(12))
                                        .inner_margin(Margin::same(10))
                                        .show(ui, |ui| {
                                            ui.set_width(ui.available_width());
                                            ui.label(
                                                RichText::new(format!(
                                                    "{}（{}次）",
                                                    issue.title, issue.count
                                                ))
                                                .size(12.0)
                                                .strong()
                                                .color(title_fg),
                                            );
                                            if !issue.evidence.is_empty() {
                                                ui.label(
                                                    RichText::new(diagnostics::redact_sensitive(&issue.evidence))
                                                        .size(10.5)
                                                        .color(TEXT_MUTED),
                                                );
                                            }
                                            ui.add_space(2.0);
                                            ui.label(
                                                RichText::new(format!("原因：{}", issue.cause))
                                                    .size(11.0)
                                                    .color(TEXT_PRIMARY),
                                            );
                                            ui.label(
                                                RichText::new(format!("建议：{}", issue.suggestion))
                                                    .size(11.0)
                                                    .color(TEXT_SECONDARY),
                                            );
                                        });
                                    ui.add_space(6.0);
                                }
                            }
                            if !report.env_notes.is_empty() {
                                ui.add_space(2.0);
                                Frame::new()
                                    .fill(CARD_BG)
                                    .stroke(Stroke::new(1.0_f32, CARD_BORDER))
                                    .corner_radius(CornerRadius::same(10))
                                    .inner_margin(Margin::same(9))
                                    .show(ui, |ui| {
                                        ui.set_width(ui.available_width());
                                        ui.label(
                                            RichText::new("环境检查").size(11.5).strong().color(TEXT_PRIMARY),
                                        );
                                        for note in &report.env_notes {
                                            ui.label(
                                                RichText::new(format!("• {}", diagnostics::redact_sensitive(note)))
                                                    .size(11.0)
                                                    .color(TEXT_SECONDARY),
                                            );
                                        }
                                    });
                            }
                        });
                        ui.separator();
                        ui.horizontal(|ui| {
                            let label = if self.diag_copied {
                                "已复制报告"
                            } else {
                                "复制反馈报告"
                            };
                            if soft_button(ui, label, Vec2::new(108.0, 28.0)).clicked() {
                                copy_md = Some(report.to_feedback_markdown());
                            }
                            if soft_button(ui, "打开日志目录", Vec2::new(96.0, 28.0)).clicked() {
                                let _ = std::fs::create_dir_all(paths::logs_dir());
                                let _ = open::that(paths::logs_dir());
                            }
                            if ui.link("邮件反馈").clicked() {
                                let _ = open::that(format!(
                                    "mailto:lizijin542@gmail.com?subject=MiHyperConnect%20v{}%20Feedback",
                                    env!("CARGO_PKG_VERSION")
                                ));
                            }
                        });
                    }
                    if reanalyze {
                        self.start_diagnostics(ctx);
                    }
                    if let Some(md) = copy_md {
                        ctx.copy_text(md);
                        self.diag_copied = true;
                    }
                });
            if !open {
                self.show_diagnostics_modal = false;
            }
        }
    }
}

impl eframe::App for MiApp {
    fn update(&mut self, ctx: &egui::Context, frame: &mut eframe::Frame) {
        if !self.rounded_applied {
            win32_window::apply_rounded_corners(frame);
            self.rounded_applied = true;
        }
        self.drain_events(ctx);
        if self.send_awaiting_result {
            let now = std::time::Instant::now();
            if check_send_awaiting_timeout(
                &mut self.send_awaiting_result,
                &mut self.send_awaiting_since,
                &mut self.send_result_overlay,
                now,
            ) {
                ctx.request_repaint_after(std::time::Duration::from_millis(80));
            } else if let Some(since) = self.send_awaiting_since {
                let rem =
                    SEND_AWAITING_TIMEOUT.saturating_sub(now.saturating_duration_since(since));
                ctx.request_repaint_after(rem.max(std::time::Duration::from_millis(80)));
            }
        }
        self.poll_diagnostics(ctx);
        self.poll_dir_exists_check(ctx);
        self.record_window_pos(ctx);
        if let Some(dirty_at) = self.pos_dirty_at
            && dirty_at.elapsed() >= std::time::Duration::from_millis(450)
        {
            self.persist_window_pos_sync(ctx);
        }
        if let Some(tray) = &self.tray
            && let Some(action) = tray.poll_action()
        {
            match action {
                TrayAction::ShowSend => {
                    self.window_visible
                        .store(true, std::sync::atomic::Ordering::Release);
                    self.send_mode = SendUiMode::InApp;
                    self.navigate(ctx, Screen::SendFiles, true);
                    ctx.send_viewport_cmd(ViewportCommand::Visible(true));
                    ctx.send_viewport_cmd(ViewportCommand::Focus);
                }
                TrayAction::ShowHub => {
                    self.window_visible
                        .store(true, std::sync::atomic::Ordering::Release);
                    self.navigate(ctx, Screen::Settings, true);
                    ctx.send_viewport_cmd(ViewportCommand::Visible(true));
                    ctx.send_viewport_cmd(ViewportCommand::Focus);
                }
                TrayAction::Quit => {
                    self.allow_quit = true;
                    ctx.send_viewport_cmd(ViewportCommand::Close);
                }
            }
        }
        let is_remote = self.daemon.as_ref().is_some_and(|d| d.is_remote_ipc);
        if ctx.input(|i| i.viewport().close_requested())
            && !self.allow_quit
            && !is_remote
            && self.config.show_tray_icon
            && self.config.setup_completed
        {
            self.window_visible
                .store(false, std::sync::atomic::Ordering::Release);
            ctx.send_viewport_cmd(ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(ViewportCommand::Visible(false));
        }

        let outer_frame = Frame::new()
            .fill(WIN_BG)
            .stroke(Stroke::new(1.0_f32, OUTER_BORDER))
            .inner_margin(Margin::symmetric(24, 16));

        egui::CentralPanel::default()
            .frame(outer_frame)
            .show(ctx, |ui| {
                // Exact manual vertical spacing across all pages so fixed window heights never clip!
                ui.spacing_mut().item_spacing.y = 0.0;
                let width = WIN_W - 48.0;
                self.render_header(ui, ctx, frame, width);
                ui.add_space(10.0);
                match self.screen {
                    Screen::Login => self.render_login(ui, ctx, width),
                    Screen::Settings => self.render_settings(ui, ctx, width),
                    Screen::Launch => self.render_launch(ui, ctx, width),
                    Screen::SendFiles => self.render_send_files(ui, ctx, width),
                }
            });

        self.render_modals(ctx);
        self.render_incoming_offer(ctx);
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        if !self.preview_mode
            && self.pos_dirty_at.take().is_some()
            && let Some(pos) = self.last_outer_pos
        {
            let is_send = self.screen == Screen::SendFiles;
            let _ = AppConfig::save_window_pos(is_send, pos);
            if let Some(d) = &self.daemon {
                let _ =
                    d.tx.try_send(DaemonCommand::UpdateWindowPos { is_send, pos });
            }
        }
        // Never shut down the background daemon when closing the Settings window!
        if let Some(d) = &self.daemon
            && !d.is_remote_ipc
        {
            let _ = d.tx.try_send(DaemonCommand::Shutdown);
        }
    }
}

impl MiApp {
    fn render_incoming_offer(&mut self, ctx: &egui::Context) {
        if self.screen == Screen::SendFiles {
            return;
        }
        let Some(offer) = self.incoming_offers.first().cloned() else {
            return;
        };
        let mut choice = None;
        egui::Window::new("收到文件传输请求")
            .id(egui::Id::new("incoming_file_offer"))
            .order(egui::Order::Foreground)
            .collapsible(false)
            .resizable(false)
            .fixed_size(Vec2::new(340.0, 160.0))
            .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
            .show(ctx, |ui| {
                ui.label(RichText::new(&offer.peer).strong());
                ui.label(&offer.filename);
                ui.label(format!(
                    "{} 个文件 · {}",
                    offer.file_count,
                    crate::daemon::format_bytes(offer.total_bytes)
                ));
                if self.incoming_offers.len() > 1 {
                    ui.label(format!("另有 {} 项请求", self.incoming_offers.len() - 1));
                }
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if primary_button(ui, "接收", 110.0, 32.0).clicked() {
                        choice = Some(true);
                    }
                    if soft_button(ui, "拒绝", Vec2::new(110.0, 32.0)).clicked() {
                        choice = Some(false);
                    }
                });
            });
        if let Some(accept) = choice
            && let Some(daemon) = &self.daemon
            && daemon
                .tx
                .try_send(DaemonCommand::RespondIncomingOffer {
                    offer_id: offer.id,
                    accept,
                })
                .is_ok()
        {
            self.incoming_offers.retain(|o| o.id != offer.id);
        }
    }
}

fn paint_tray_mode_row(ui: &mut egui::Ui, row: Rect, pad: f32, mode: &mut TrayOpenMode) -> bool {
    ui.painter().text(
        Pos2::new(row.left() + pad, row.center().y - 7.5),
        Align2::LEFT_CENTER,
        "托盘打开设置方式",
        FontId::proportional(13.0),
        TEXT_PRIMARY,
    );
    ui.painter().text(
        Pos2::new(row.left() + pad, row.center().y + 9.0),
        Align2::LEFT_CENTER,
        "两种模式均不弹右键菜单，可在设置底栏退出",
        FontId::proportional(10.6),
        TEXT_MUTED,
    );
    let track_w = 96.0_f32;
    let track_h = 26.0_f32;
    let track = Rect::from_min_size(
        Pos2::new(row.right() - pad - track_w, row.center().y - track_h * 0.5),
        Vec2::new(track_w, track_h),
    );
    let resp = ui.interact(track, ui.id().with("tray_open_mode_slider"), Sense::click());
    let mut changed = false;
    if resp.clicked() {
        let clicked_right = resp
            .interact_pointer_pos()
            .is_some_and(|p| p.x >= track.center().x);
        let next = if clicked_right {
            TrayOpenMode::RightClick
        } else if resp.interact_pointer_pos().is_some() {
            TrayOpenMode::DoubleClick
        } else if *mode == TrayOpenMode::DoubleClick {
            TrayOpenMode::RightClick
        } else {
            TrayOpenMode::DoubleClick
        };
        if next != *mode {
            *mode = next;
            changed = true;
        }
    }
    let is_right = *mode == TrayOpenMode::RightClick;
    let t = ui.ctx().animate_bool_responsive(resp.id, is_right);
    ui.painter()
        .rect_filled(track, CornerRadius::same(13), STEP_TRACK_BG);
    ui.painter().rect_stroke(
        track,
        CornerRadius::same(13),
        Stroke::new(1.0_f32, CARD_BORDER),
        StrokeKind::Inside,
    );
    let thumb_w = (track_w - 6.0) * 0.5;
    let thumb_x = egui::lerp(track.left() + 3.0..=track.left() + 3.0 + thumb_w, t);
    let thumb = Rect::from_min_size(
        Pos2::new(thumb_x, track.top() + 3.0),
        Vec2::new(thumb_w, track_h - 6.0),
    );
    ui.painter()
        .rect_filled(thumb, CornerRadius::same(10), BLUE);
    ui.painter().text(
        Pos2::new(track.left() + track_w * 0.25 + 1.0, track.center().y),
        Align2::CENTER_CENTER,
        "双击",
        FontId::proportional(11.0),
        if is_right {
            TEXT_SECONDARY
        } else {
            Color32::WHITE
        },
    );
    ui.painter().text(
        Pos2::new(track.left() + track_w * 0.75 - 1.0, track.center().y),
        Align2::CENTER_CENTER,
        "右键",
        FontId::proportional(11.0),
        if is_right {
            Color32::WHITE
        } else {
            TEXT_SECONDARY
        },
    );
    changed
}

fn paint_toggle_row(
    ui: &mut egui::Ui,
    row: Rect,
    pad: f32,
    title: &str,
    sub: &str,
    on: &mut bool,
    id: &str,
) -> bool {
    let toggle_w = 40.0_f32;
    let toggle_h = 22.0_f32;
    let toggle_rect = Rect::from_min_size(
        Pos2::new(
            row.right() - pad - toggle_w,
            row.center().y - toggle_h * 0.5,
        ),
        Vec2::new(toggle_w, toggle_h),
    );
    ui.painter().text(
        Pos2::new(row.left() + pad, row.center().y - 7.5),
        Align2::LEFT_CENTER,
        title,
        FontId::proportional(13.0),
        TEXT_PRIMARY,
    );
    ui.painter().text(
        Pos2::new(row.left() + pad, row.center().y + 9.0),
        Align2::LEFT_CENTER,
        sub,
        FontId::proportional(11.0),
        TEXT_MUTED,
    );

    // Entire right-hand pill + row click toggles reliably
    let resp = ui.interact(row, ui.id().with(id), Sense::click());
    let mut changed = false;
    if resp.clicked() {
        *on = !*on;
        changed = true;
    }
    let how_on = ui.ctx().animate_bool_responsive(resp.id, *on);
    let fill = if *on { BLUE } else { TOGGLE_OFF };
    ui.painter()
        .rect_filled(toggle_rect, CornerRadius::same(11), fill);
    let knob_x = egui::lerp(
        toggle_rect.left() + 11.0..=toggle_rect.right() - 11.0,
        how_on,
    );
    ui.painter().circle_filled(
        Pos2::new(knob_x, toggle_rect.center().y),
        8.5,
        Color32::WHITE,
    );
    changed
}

fn primary_button(ui: &mut egui::Ui, label: &str, width: f32, height: f32) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, height), Sense::click());
    let fill = if resp.is_pointer_button_down_on() {
        BLUE_HOVER
    } else if resp.hovered() {
        Color32::from_rgb(20, 108, 224)
    } else {
        BLUE
    };
    ui.painter().rect_filled(rect, CornerRadius::same(12), fill);
    ui.painter().text(
        rect.center(),
        Align2::CENTER_CENTER,
        label,
        FontId::proportional(14.0),
        Color32::WHITE,
    );
    resp
}

fn soft_button(ui: &mut egui::Ui, label: &str, size: Vec2) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    paint_button_body(
        ui,
        rect,
        &resp,
        label,
        BTN_SOFT_BG,
        BTN_SOFT_HOVER,
        TEXT_PRIMARY,
        12.0,
    );
    resp
}

fn paint_soft_button(ui: &mut egui::Ui, rect: Rect, label: &str, id: &str) -> egui::Response {
    let resp = ui.interact(rect, ui.id().with(id), Sense::click());
    paint_button_body(
        ui,
        rect,
        &resp,
        label,
        BTN_SOFT_BG,
        BTN_SOFT_HOVER,
        TEXT_PRIMARY,
        12.0,
    );
    resp
}

fn paint_preset_button(
    ui: &mut egui::Ui,
    rect: Rect,
    label: &str,
    id: impl std::hash::Hash,
) -> egui::Response {
    let resp = ui.interact(rect, ui.id().with(id), Sense::click());
    paint_button_body(
        ui,
        rect,
        &resp,
        label,
        Color32::WHITE,
        BTN_SOFT_BG,
        TEXT_SECONDARY,
        11.0,
    );
    resp
}

#[allow(clippy::too_many_arguments)]
fn paint_button_body(
    ui: &mut egui::Ui,
    rect: Rect,
    resp: &egui::Response,
    label: &str,
    bg: Color32,
    hover_bg: Color32,
    fg: Color32,
    font_size: f32,
) {
    let fill = if resp.hovered() { hover_bg } else { bg };
    ui.painter().rect_filled(rect, CornerRadius::same(9), fill);
    ui.painter().rect_stroke(
        rect,
        CornerRadius::same(9),
        Stroke::new(1.0_f32, CARD_BORDER),
        StrokeKind::Inside,
    );
    ui.painter().text(
        rect.center(),
        Align2::CENTER_CENTER,
        label,
        FontId::proportional(font_size),
        fg,
    );
}

fn centered_link_bar(ui: &mut egui::Ui, width: f32, items: &[&str]) -> Option<usize> {
    let sep = "   ·   ";
    let font = FontId::proportional(12.0);
    let widths: Vec<f32> = items
        .iter()
        .map(|s| {
            ui.painter()
                .layout_no_wrap((*s).into(), font.clone(), TEXT_SECONDARY)
                .size()
                .x
                + 8.0
        })
        .collect();
    let sep_w = ui
        .painter()
        .layout_no_wrap(sep.into(), font.clone(), TEXT_MUTED)
        .size()
        .x;
    let total_w: f32 = widths.iter().sum::<f32>() + sep_w * items.len().saturating_sub(1) as f32;

    let (row, _) = ui.allocate_exact_size(Vec2::new(width, 22.0), Sense::hover());
    let mut x = row.center().x - total_w * 0.5;
    let mut clicked = None;
    for (i, label) in items.iter().enumerate() {
        let r = Rect::from_min_size(Pos2::new(x, row.top()), Vec2::new(widths[i], 22.0));
        let resp = ui.interact(r, ui.id().with(("link_bar", items[0], i)), Sense::click());
        let color = if resp.hovered() {
            BLUE_LINK
        } else {
            TEXT_SECONDARY
        };
        ui.painter().text(
            r.center(),
            Align2::CENTER_CENTER,
            *label,
            font.clone(),
            color,
        );
        if resp.clicked() {
            clicked = Some(i);
        }
        x += widths[i];
        if i + 1 < items.len() {
            ui.painter().text(
                Pos2::new(x + sep_w * 0.5, row.center().y),
                Align2::CENTER_CENTER,
                sep,
                font.clone(),
                Color32::from_rgb(148, 163, 184),
            );
            x += sep_w;
        }
    }
    clicked
}

fn draw_device_glyph(ui: &egui::Ui, c: Pos2, device_type: u32, fg: Color32, scale: f32) {
    let stroke = Stroke::new(1.6_f32 * scale.max(1.0), fg);
    match device_type {
        // Tablet (2)
        2 => {
            let r = Rect::from_center_size(c, Vec2::new(18.0 * scale, 14.0 * scale));
            ui.painter()
                .rect_stroke(r, CornerRadius::same(2), stroke, StrokeKind::Middle);
            ui.painter()
                .circle_filled(Pos2::new(r.right() - 2.6 * scale, c.y), 1.1 * scale, fg);
        }
        // PC / Laptop (4, 21)
        4 | 21 => {
            let screen = Rect::from_center_size(
                Pos2::new(c.x, c.y - 1.5 * scale),
                Vec2::new(16.0 * scale, 11.0 * scale),
            );
            ui.painter()
                .rect_stroke(screen, CornerRadius::same(2), stroke, StrokeKind::Middle);
            ui.painter().line_segment(
                [
                    Pos2::new(c.x - 10.0 * scale, c.y + 6.0 * scale),
                    Pos2::new(c.x + 10.0 * scale, c.y + 6.0 * scale),
                ],
                stroke,
            );
        }
        // Phone (1 or default)
        _ => {
            let r = Rect::from_center_size(c, Vec2::new(12.0 * scale, 19.0 * scale));
            ui.painter()
                .rect_stroke(r, CornerRadius::same(2), stroke, StrokeKind::Middle);
            ui.painter().line_segment(
                [
                    Pos2::new(c.x - 2.2 * scale, r.bottom() - 2.5 * scale),
                    Pos2::new(c.x + 2.2 * scale, r.bottom() - 2.5 * scale),
                ],
                stroke,
            );
        }
    }
}

fn ellipsize_orb_name(s: &str, max_chars: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= max_chars {
        return s.to_string();
    }
    let head: String = chars[..max_chars.saturating_sub(1)].iter().collect();
    format!("{head}…")
}

#[allow(dead_code)]
fn draw_device_icon(ui: &egui::Ui, rect: Rect, device_type: u32, connected: bool) {
    let bg = if connected { GREEN_BG } else { STEP_TRACK_BG };
    let fg = if connected {
        GREEN_TEXT
    } else {
        TEXT_SECONDARY
    };
    ui.painter().rect_filled(rect, CornerRadius::same(9), bg);
    draw_device_glyph(ui, rect.center(), device_type, fg, 1.0);
}

fn draw_default_avatar(ui: &egui::Ui, rect: Rect) {
    let c = rect.center();
    let rad = rect.width() * 0.5;
    ui.painter()
        .circle_filled(c, rad, Color32::from_rgb(99, 130, 246));
    ui.painter()
        .circle_filled(Pos2::new(c.x, c.y - rad * 0.16), rad * 0.30, Color32::WHITE);
    ui.painter().circle_filled(
        Pos2::new(c.x, c.y + rad * 0.56),
        rad * 0.52,
        Color32::from_rgb(241, 245, 249),
    );
}

fn make_circular_rgba(img: &image::DynamicImage, size: u32) -> Vec<u8> {
    let resized = img.resize_to_fill(size, size, image::imageops::FilterType::CatmullRom);
    let mut raw = resized.to_rgba8().into_raw();
    let center = size as f32 * 0.5;
    let r = size as f32 * 0.5 - 0.5;
    for y in 0..size {
        for x in 0..size {
            let dx = x as f32 + 0.5 - center;
            let dy = y as f32 + 0.5 - center;
            let dist = (dx * dx + dy * dy).sqrt() - r;
            let a = (0.7 - dist).clamp(0.0, 1.0);
            let idx = ((y * size + x) * 4 + 3) as usize;
            raw[idx] = (raw[idx] as f32 * a) as u8;
        }
    }
    raw
}

fn build_dir_presets() -> Vec<(&'static str, PathBuf)> {
    #[cfg(target_os = "windows")]
    {
        let dl = directories::UserDirs::new()
            .and_then(|u| u.download_dir().map(|p| p.to_path_buf()))
            .unwrap_or_else(paths::default_receive_dir);
        let desk = directories::UserDirs::new()
            .and_then(|u| u.desktop_dir().map(|p| p.to_path_buf()))
            .unwrap_or_else(|| dl.clone());
        vec![
            ("D:\\小米互联", PathBuf::from(r"D:\小米互联服务")),
            ("下载\\接收", dl.join("MiHyperConnect")),
            ("桌面", desk),
            ("下载目录", dl),
        ]
    }
    #[cfg(not(target_os = "windows"))]
    {
        let home = directories::UserDirs::new()
            .map(|u| u.home_dir().to_path_buf())
            .unwrap_or_else(paths::data_dir);
        let dl = directories::UserDirs::new()
            .and_then(|u| u.download_dir().map(|p| p.to_path_buf()))
            .unwrap_or_else(|| home.join("Downloads"));
        let desk = directories::UserDirs::new()
            .and_then(|u| u.desktop_dir().map(|p| p.to_path_buf()))
            .unwrap_or_else(|| home.join("Desktop"));
        vec![
            ("主目录\\互传", home.join("MiHyperConnect")),
            ("下载\\接收", dl.join("MiHyperConnect")),
            ("桌面", desk),
            ("下载目录", dl),
        ]
    }
}

fn ellipsize_path(s: &str, max_chars: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= max_chars {
        return s.to_string();
    }
    let tail: String = chars[chars.len() - (max_chars - 12)..].iter().collect();
    let head: String = chars[..9].iter().collect();
    format!("{head}…{tail}")
}

fn draw_demo_qr(ui: &mut egui::Ui, size: f32) {
    if let Ok(code) = qrcode::QrCode::new("https://example.com/mi-hyperconnect-demo") {
        let matrix = code.to_colors();
        let w = code.width();
        let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
        ui.painter()
            .rect_filled(rect, CornerRadius::same(8), Color32::WHITE);
        let cell = (size - 16.0) / w as f32;
        for y in 0..w {
            for x in 0..w {
                if matrix[y * w + x] == qrcode::Color::Dark {
                    let r = Rect::from_min_size(
                        Pos2::new(
                            rect.left() + 8.0 + x as f32 * cell,
                            rect.top() + 8.0 + y as f32 * cell,
                        ),
                        Vec2::splat(cell),
                    );
                    ui.painter()
                        .rect_filled(r, CornerRadius::ZERO, TEXT_PRIMARY);
                }
            }
        }
    }
}

fn install_light_theme_and_fonts(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::light();
    visuals.window_fill = WIN_BG;
    visuals.panel_fill = WIN_BG;
    visuals.window_stroke = Stroke::new(1.0_f32, OUTER_BORDER);
    visuals.window_corner_radius = CornerRadius::same(16);
    visuals.widgets.noninteractive.bg_fill = CARD_BG;
    visuals.widgets.inactive.corner_radius = CornerRadius::same(9);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(9);
    visuals.widgets.active.corner_radius = CornerRadius::same(9);
    visuals.selection.bg_fill = Color32::from_rgb(191, 219, 254);
    ctx.set_visuals(visuals);
    ctx.style_mut(|s| {
        s.animation_time = 0.08;
    });

    let mut candidates = vec![
        r"C:\Windows\Fonts\MiSans-Regular.otf".to_string(),
        r"C:\Windows\Fonts\MiSans-Normal.otf".to_string(),
        r"C:\Windows\Fonts\MiSans-Regular.ttf".to_string(),
    ];
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        candidates.push(format!(
            r"{local}\Microsoft\Windows\Fonts\MiSans-Regular.otf"
        ));
        candidates.push(format!(
            r"{local}\Microsoft\Windows\Fonts\MiSans-Regular.ttf"
        ));
    }
    candidates.extend([
        "/usr/share/fonts/opentype/misans/MiSans-Regular.otf".to_string(),
        "/usr/share/fonts/truetype/misans/MiSans-Regular.ttf".to_string(),
        r"C:\Windows\Fonts\msyh.ttc".to_string(),
        r"C:\Windows\Fonts\simhei.ttf".to_string(),
        "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc".to_string(),
        "/usr/share/fonts/truetype/noto/NotoSansCJK-Regular.ttc".to_string(),
        "/usr/share/fonts/truetype/wqy/wqy-microhei.ttc".to_string(),
    ]);
    let mut fonts = FontDefinitions::default();
    for path in &candidates {
        if let Ok(bytes) = std::fs::read(path) {
            fonts
                .font_data
                .insert("cjk".into(), Arc::new(FontData::from_owned(bytes)));
            fonts
                .families
                .entry(FontFamily::Proportional)
                .or_default()
                .insert(0, "cjk".into());
            fonts
                .families
                .entry(FontFamily::Monospace)
                .or_default()
                .push("cjk".into());
            break;
        }
    }
    ctx.set_fonts(fonts);
}

fn read_file_capped(path: &std::path::Path, max_bytes: u64) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let file = std::fs::File::open(path)?;
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "file exceeds size limit",
        ));
    }
    Ok(buf)
}

fn handle_send_dispatch_result(
    dispatch_ok: bool,
    send_awaiting_result: &mut bool,
    send_awaiting_since: &mut Option<std::time::Instant>,
    send_result_overlay: &mut Option<(bool, String, std::time::Instant)>,
    now: std::time::Instant,
) {
    if dispatch_ok {
        *send_awaiting_result = true;
        *send_awaiting_since = Some(now);
    } else {
        *send_awaiting_result = false;
        *send_awaiting_since = None;
        *send_result_overlay = Some((
            false,
            "发送请求未能送达后台服务，请稍后重试".into(),
            now + std::time::Duration::from_secs(2),
        ));
    }
}

fn handle_account_updated_send_state(
    send_awaiting_result: &mut bool,
    send_awaiting_since: &mut Option<std::time::Instant>,
) {
    *send_awaiting_result = false;
    *send_awaiting_since = None;
}

fn handle_send_channel_disconnected(
    send_awaiting_result: &mut bool,
    send_awaiting_since: &mut Option<std::time::Instant>,
    send_result_overlay: &mut Option<(bool, String, std::time::Instant)>,
    now: std::time::Instant,
) -> bool {
    if *send_awaiting_result {
        *send_awaiting_result = false;
        *send_awaiting_since = None;
        *send_result_overlay = Some((
            false,
            "与后台服务连接已断开，请重试".into(),
            now + std::time::Duration::from_secs(2),
        ));
        true
    } else {
        *send_awaiting_since = None;
        false
    }
}

fn check_send_awaiting_timeout(
    send_awaiting_result: &mut bool,
    send_awaiting_since: &mut Option<std::time::Instant>,
    send_result_overlay: &mut Option<(bool, String, std::time::Instant)>,
    now: std::time::Instant,
) -> bool {
    if *send_awaiting_result
        && send_awaiting_since
            .is_some_and(|since| now.saturating_duration_since(since) >= SEND_AWAITING_TIMEOUT)
    {
        *send_awaiting_result = false;
        *send_awaiting_since = None;
        *send_result_overlay = Some((
            false,
            "发送状态等待超时，请检查设备后重试".into(),
            now + std::time::Duration::from_secs(2),
        ));
        true
    } else {
        false
    }
}

fn handle_terminal_send_transfer(
    tr: &TransferSnapshot,
    on_send_screen: bool,
    send_awaiting_result: &mut bool,
    send_awaiting_since: &mut Option<std::time::Instant>,
    send_queue: &mut Vec<PathBuf>,
    send_result_overlay: &mut Option<(bool, String, std::time::Instant)>,
    now: std::time::Instant,
) -> bool {
    if on_send_screen && *send_awaiting_result && tr.done && tr.direction.starts_with("发送") {
        *send_awaiting_result = false;
        *send_awaiting_since = None;
        let detail = if tr.failed {
            tr.status.clone()
        } else {
            tr.direction.clone()
        };
        *send_result_overlay = Some((!tr.failed, detail, now + std::time::Duration::from_secs(2)));
        if !tr.failed {
            send_queue.clear();
        }
        true
    } else {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_send_transfer(failed: bool) -> TransferSnapshot {
        TransferSnapshot {
            direction: "发送 → Xiaomi Pad".into(),
            filename: "report.pdf".into(),
            transferred: if failed { 10 } else { 100 },
            total: 100,
            status: if failed {
                "连接中断".into()
            } else {
                "已完成".into()
            },
            done: true,
            failed,
            show_popup: true,
        }
    }

    #[test]
    fn send_dispatch_failure_keeps_queue_and_sets_error_overlay() {
        let mut awaiting = false;
        let mut since = None;
        let queue = vec![PathBuf::from("keep.pdf")];
        let mut overlay = None;
        let now = std::time::Instant::now();

        handle_send_dispatch_result(false, &mut awaiting, &mut since, &mut overlay, now);
        assert!(!awaiting);
        assert!(since.is_none());
        assert_eq!(queue, vec![PathBuf::from("keep.pdf")]);
        let Some((ok, ref detail, _)) = overlay else {
            panic!("expected error overlay on try_send failure");
        };
        assert!(!ok);
        assert!(!detail.is_empty());

        handle_send_dispatch_result(true, &mut awaiting, &mut since, &mut overlay, now);
        assert!(awaiting);
        assert_eq!(since, Some(now));
        assert_eq!(queue, vec![PathBuf::from("keep.pdf")]);
    }

    #[test]
    fn send_awaiting_resets_on_timeout_and_disconnect_preserving_queue() {
        let queue = [PathBuf::from("report.pdf")];
        let t0 = std::time::Instant::now();
        let mut awaiting = true;
        let mut since = Some(t0);
        let mut overlay = None;

        assert!(!check_send_awaiting_timeout(
            &mut awaiting,
            &mut since,
            &mut overlay,
            t0 + std::time::Duration::from_secs(59),
        ));
        assert!(awaiting);
        assert!(check_send_awaiting_timeout(
            &mut awaiting,
            &mut since,
            &mut overlay,
            t0 + SEND_AWAITING_TIMEOUT,
        ));
        assert!(!awaiting);
        assert!(since.is_none());
        assert!(matches!(overlay, Some((false, _, _))));
        assert_eq!(queue.len(), 1);

        awaiting = true;
        since = Some(t0);
        overlay = None;
        assert!(handle_send_channel_disconnected(
            &mut awaiting,
            &mut since,
            &mut overlay,
            t0 + std::time::Duration::from_secs(1),
        ));
        assert!(!awaiting);
        assert!(since.is_none());
        assert!(matches!(overlay, Some((false, _, _))));
        assert_eq!(queue.len(), 1);
    }

    #[test]
    fn account_updated_resets_send_awaiting_result() {
        let mut awaiting = true;
        let mut since = Some(std::time::Instant::now());
        handle_account_updated_send_state(&mut awaiting, &mut since);
        assert!(!awaiting);
        assert!(since.is_none());
    }

    #[test]
    fn failed_send_transfer_preserves_queue_while_success_clears_it() {
        let mut awaiting = true;
        let mut since = Some(std::time::Instant::now());
        let mut queue = vec![PathBuf::from("a.pdf"), PathBuf::from("b.jpg")];
        let mut overlay = None;
        let now = std::time::Instant::now();

        assert!(handle_terminal_send_transfer(
            &sample_send_transfer(true),
            true,
            &mut awaiting,
            &mut since,
            &mut queue,
            &mut overlay,
            now,
        ));
        assert!(!awaiting);
        assert!(since.is_none());
        assert_eq!(queue.len(), 2);
        assert!(matches!(overlay, Some((false, _, _))));

        awaiting = true;
        since = Some(now);
        assert!(handle_terminal_send_transfer(
            &sample_send_transfer(false),
            true,
            &mut awaiting,
            &mut since,
            &mut queue,
            &mut overlay,
            now,
        ));
        assert!(!awaiting);
        assert!(since.is_none());
        assert!(queue.is_empty());
        assert!(matches!(overlay, Some((true, _, _))));
    }

    #[test]
    fn read_file_capped_enforces_size_limit() {
        let path = std::env::temp_dir().join(format!("mhc-cap-{}", uuid::Uuid::new_v4()));
        std::fs::write(&path, b"0123456789").unwrap();
        assert_eq!(read_file_capped(&path, 10).unwrap(), b"0123456789");
        assert!(read_file_capped(&path, 9).is_err());
        let _ = std::fs::remove_file(&path);
    }
}
