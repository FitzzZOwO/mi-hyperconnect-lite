//! Authenticated local loopback IPC between the lightweight `--daemon` host
//! (tray + Tokio core + native popups) and the on-demand `--settings` GUI process.
use crate::daemon::{DaemonCommand, DaemonEvent, DaemonHandle};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    io::{BufRead, BufReader, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    time::Duration,
};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader as TokioBufReader},
    net::TcpListener,
    sync::{broadcast, mpsc as tmpsc, watch},
};

const MAX_IPC_LINE_BYTES: usize = 512 * 1024;
const MAX_IPC_CONNECTIONS: usize = 16;
const IPC_AUTH_TIMEOUT: Duration = Duration::from_secs(3);
const IPC_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

fn is_valid_nonce(nonce: &str) -> bool {
    (16..=128).contains(&nonce.len()) && nonce.bytes().all(|b| b.is_ascii_hexdigit())
}

fn compute_server_proof(token: &str, client_nonce: &str, server_nonce: &str) -> String {
    let msg = format!("srv:{client_nonce}:{server_nonce}");
    mi_core::common::hmac_sha256_hex(token.as_bytes(), msg.as_bytes())
}

fn compute_client_proof(token: &str, client_nonce: &str, server_nonce: &str) -> String {
    let msg = format!("cli:{client_nonce}:{server_nonce}");
    mi_core::common::hmac_sha256_hex(token.as_bytes(), msg.as_bytes())
}

async fn write_line_timeout(writer: &mut tokio::net::tcp::OwnedWriteHalf, bytes: &[u8]) -> bool {
    matches!(
        tokio::time::timeout(IPC_WRITE_TIMEOUT, async {
            writer.write_all(bytes).await?;
            writer.write_all(b"\n").await
        })
        .await,
        Ok(Ok(()))
    )
}

fn read_line_sync_limited<R: BufRead>(
    reader: &mut R,
    limit: usize,
) -> std::io::Result<Option<String>> {
    let mut buf = Vec::new();
    let max_read = (limit as u64).saturating_add(1);
    let n = std::io::Read::take(reader, max_read).read_until(b'\n', &mut buf)?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > limit || (buf.len() == limit && !buf.ends_with(b"\n")) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "IPC line exceeds maximum allowed length",
        ));
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

async fn read_line_limited<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    limit: usize,
) -> std::io::Result<Option<String>> {
    let mut buf = Vec::new();
    let max_read = (limit as u64).saturating_add(1);
    let n = reader.take(max_read).read_until(b'\n', &mut buf).await?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > limit || (buf.len() == limit && !buf.ends_with(b"\n")) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "IPC line exceeds maximum allowed length",
        ));
    }
    let line = String::from_utf8(buf)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    Ok(Some(line))
}

fn handle_open_send_request(
    append_files: &[PathBuf],
    send_clients: &AtomicUsize,
    snapshot: &Mutex<DaemonSnapshot>,
    bcast_tx: &broadcast::Sender<DaemonEvent>,
    on_send: &(dyn Fn(&[PathBuf]) + Send + Sync),
) {
    let already_open = send_clients.load(Ordering::Acquire) > 0;
    if !append_files.is_empty() {
        if !already_open {
            let mut g = snapshot.lock().unwrap_or_else(|e| e.into_inner());
            for p in append_files {
                if !g.pending_send_files.contains(p) {
                    g.pending_send_files.push(p.clone());
                }
            }
        } else {
            let _ = bcast_tx.send(DaemonEvent::AppendSendFiles(append_files.to_vec()));
        }
    }
    if !already_open {
        on_send(append_files);
    } else {
        let _ = crate::win32_window::focus_existing_window_by_title("发送文件 · 小米互联轻量版");
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IpcEndpoint {
    pub port: u16,
    pub token: String,
}

#[derive(Serialize, Deserialize)]
struct HelloInit {
    op: String,
    client_nonce: String,
}

#[derive(Serialize, Deserialize)]
struct HelloChallenge {
    server_nonce: String,
    server_proof: String,
}

#[derive(Serialize, Deserialize)]
struct HelloAuth {
    op: String,
    client_proof: String,
    #[serde(default)]
    show_only: bool,
    #[serde(default)]
    open_send: bool,
    #[serde(default)]
    is_send_client: bool,
    #[serde(default)]
    append_files: Vec<PathBuf>,
}

#[derive(Serialize, Deserialize)]
struct AuthAck {
    ok: bool,
}

fn tokens_equal(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).unwrap_u8() == 1
}

pub fn ipc_file() -> PathBuf {
    mi_core::paths::data_dir().join("daemon.ipc")
}

pub fn load_endpoint() -> Option<IpcEndpoint> {
    let bytes = std::fs::read(ipc_file()).ok()?;
    serde_json::from_slice(&bytes).ok()
}

pub fn save_endpoint(ep: &IpcEndpoint) -> Result<()> {
    let json = serde_json::to_vec(ep)?;
    mi_core::common::write_private_file_sync(&ipc_file(), &json)
}

pub fn remove_endpoint() {
    let _ = std::fs::remove_file(ipc_file());
}

/// Shared state kept by the daemon so newly opened `--settings` windows receive
/// immediate account/devices/log context without waiting for the next event.
#[derive(Default)]
pub struct DaemonSnapshot {
    pub account: Option<mi_core::AccountRecord>,
    pub devices: Vec<mi_core::discovery::DeviceEndpoint>,
    pub connected_peers: Vec<(Ipv4Addr, u16)>,
    pub pending_send_files: Vec<PathBuf>,
    pub incoming_offers: Vec<crate::daemon::IncomingOffer>,
    pub session_state: String,
    pub logs: std::collections::VecDeque<String>,
}

impl DaemonSnapshot {
    pub fn apply(&mut self, ev: &DaemonEvent) {
        match ev {
            DaemonEvent::AccountUpdated(a) => self.account = a.clone(),
            DaemonEvent::DevicesUpdated(d) => self.devices = d.clone(),
            DaemonEvent::ConnectedPeersUpdated(c) => self.connected_peers = c.clone(),
            DaemonEvent::SessionState(s) => self.session_state = s.clone(),
            DaemonEvent::IncomingOffers(offers) => self.incoming_offers = offers.clone(),
            DaemonEvent::Log(l) => {
                self.logs.push_back(l.clone());
                while self.logs.len() > 120 {
                    self.logs.pop_front();
                }
            }
            _ => {}
        }
    }

    fn events(&self) -> Vec<DaemonEvent> {
        let mut out = vec![
            DaemonEvent::AccountUpdated(self.account.clone()),
            DaemonEvent::DevicesUpdated(self.devices.clone()),
            DaemonEvent::ConnectedPeersUpdated(self.connected_peers.clone()),
            DaemonEvent::IncomingOffers(self.incoming_offers.clone()),
        ];
        if !self.session_state.is_empty() {
            out.push(DaemonEvent::SessionState(self.session_state.clone()));
        }
        for l in &self.logs {
            out.push(DaemonEvent::Log(l.clone()));
        }
        out
    }
}

pub async fn run_server(
    cmd_tx: tmpsc::Sender<DaemonCommand>,
    bcast_tx: broadcast::Sender<DaemonEvent>,
    snapshot: Arc<Mutex<DaemonSnapshot>>,
    shutdown_rx: watch::Receiver<bool>,
    on_show_settings: impl Fn() + Send + Sync + 'static,
    on_show_send: impl Fn(&[PathBuf]) + Send + Sync + 'static,
) -> Result<()> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let port = listener.local_addr()?.port();
    let token = uuid::Uuid::new_v4().simple().to_string();
    save_endpoint(&IpcEndpoint {
        port,
        token: token.clone(),
    })?;
    tracing::info!("daemon IPC listening on 127.0.0.1:{port}");
    run_server_on_listener(
        listener,
        token,
        cmd_tx,
        bcast_tx,
        snapshot,
        shutdown_rx,
        on_show_settings,
        on_show_send,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_server_on_listener(
    listener: TcpListener,
    token: String,
    cmd_tx: tmpsc::Sender<DaemonCommand>,
    bcast_tx: broadcast::Sender<DaemonEvent>,
    snapshot: Arc<Mutex<DaemonSnapshot>>,
    mut shutdown_rx: watch::Receiver<bool>,
    on_show_settings: impl Fn() + Send + Sync + 'static,
    on_show_send: impl Fn(&[PathBuf]) + Send + Sync + 'static,
) -> Result<()> {
    let on_show = Arc::new(on_show_settings);
    let on_send = Arc::new(on_show_send);
    let send_clients = Arc::new(AtomicUsize::new(0));
    let conn_limit = Arc::new(tokio::sync::Semaphore::new(MAX_IPC_CONNECTIONS));

    loop {
        let accepted = tokio::select! {
            res = listener.accept() => res,
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    tracing::info!("daemon IPC server shutting down");
                    break;
                }
                continue;
            }
        };
        let (stream, _) = match accepted {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!("IPC accept error: {e}");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let Ok(permit) = conn_limit.clone().try_acquire_owned() else {
            tracing::warn!(
                "IPC connection limit reached ({MAX_IPC_CONNECTIONS}); rejecting client"
            );
            drop(stream);
            continue;
        };
        let token = token.clone();
        let cmd_tx = cmd_tx.clone();
        let bcast_sub = bcast_tx.clone();
        let bcast_fwd = bcast_tx.clone();
        let snapshot = snapshot.clone();
        let on_show = on_show.clone();
        let on_send = on_send.clone();
        let send_clients = send_clients.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let (read_half, mut write_half) = stream.into_split();
            let mut reader = TokioBufReader::new(read_half);
            let init = match tokio::time::timeout(
                IPC_AUTH_TIMEOUT,
                read_line_limited(&mut reader, MAX_IPC_LINE_BYTES),
            )
            .await
            {
                Ok(Ok(Some(line))) => match serde_json::from_str::<HelloInit>(line.trim()) {
                    Ok(h) if h.op == "hello_init" && is_valid_nonce(&h.client_nonce) => h,
                    _ => {
                        tracing::warn!("IPC rejected invalid hello_init frame");
                        return;
                    }
                },
                Ok(Err(err)) => {
                    tracing::warn!("IPC rejected invalid hello_init frame: {err}");
                    return;
                }
                _ => return,
            };
            let server_nonce = uuid::Uuid::new_v4().simple().to_string();
            let challenge = HelloChallenge {
                server_proof: compute_server_proof(&token, &init.client_nonce, &server_nonce),
                server_nonce: server_nonce.clone(),
            };
            let Ok(challenge_json) = serde_json::to_vec(&challenge) else {
                return;
            };
            if !write_line_timeout(&mut write_half, &challenge_json).await {
                return;
            }
            let hello = match tokio::time::timeout(
                IPC_AUTH_TIMEOUT,
                read_line_limited(&mut reader, MAX_IPC_LINE_BYTES),
            )
            .await
            {
                Ok(Ok(Some(line))) => match serde_json::from_str::<HelloAuth>(line.trim()) {
                    Ok(h) if h.op == "hello_auth" => h,
                    _ => {
                        tracing::warn!("IPC rejected invalid hello_auth frame");
                        return;
                    }
                },
                Ok(Err(err)) => {
                    tracing::warn!("IPC rejected invalid hello_auth frame: {err}");
                    return;
                }
                _ => return,
            };
            let expected_client_proof =
                compute_client_proof(&token, &init.client_nonce, &server_nonce);
            if !tokens_equal(&hello.client_proof, &expected_client_proof) {
                tracing::warn!("IPC rejected unauthorized client");
                return;
            }
            let ack_json = br#"{"ok":true}"#;
            if hello.show_only {
                on_show();
                let _ = write_line_timeout(&mut write_half, ack_json).await;
                return;
            }
            if hello.open_send {
                handle_open_send_request(
                    &hello.append_files,
                    &send_clients,
                    &snapshot,
                    &bcast_fwd,
                    on_send.as_ref(),
                );
                let _ = write_line_timeout(&mut write_half, ack_json).await;
                return;
            }
            // Subscribe to event broadcasts only after mutual challenge-response succeeds.
            let mut rx = bcast_sub.subscribe();
            if !write_line_timeout(&mut write_half, ack_json).await {
                return;
            }
            let _send_client_guard = if hello.is_send_client {
                send_clients.fetch_add(1, Ordering::AcqRel);
                Some(SendClientGuard(send_clients.clone()))
            } else {
                None
            };
            let init_events = {
                let mut g = snapshot.lock().unwrap_or_else(|e| e.into_inner());
                let mut evs = g.events();
                if hello.is_send_client && !g.pending_send_files.is_empty() {
                    evs.push(DaemonEvent::AppendSendFiles(std::mem::take(
                        &mut g.pending_send_files,
                    )));
                }
                evs
            };
            for ev in init_events {
                if let Ok(json) = serde_json::to_vec(&ev)
                    && !write_line_timeout(&mut write_half, &json).await
                {
                    return;
                }
            }
            let writer_task = tokio::spawn(async move {
                loop {
                    match rx.recv().await {
                        Ok(ev) => {
                            if let Ok(json) = serde_json::to_vec(&ev)
                                && !write_line_timeout(&mut write_half, &json).await
                            {
                                break;
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
            });
            loop {
                match read_line_limited(&mut reader, MAX_IPC_LINE_BYTES).await {
                    Ok(Some(cmd_line)) => {
                        if let Ok(cmd) = serde_json::from_str::<DaemonCommand>(cmd_line.trim()) {
                            let is_shutdown = matches!(cmd, DaemonCommand::Shutdown);
                            let _ = cmd_tx.send(cmd).await;
                            if is_shutdown {
                                break;
                            }
                        }
                    }
                    Ok(None) => break,
                    Err(err) => {
                        tracing::warn!("IPC command read error: {err}");
                        break;
                    }
                }
            }
            writer_task.abort();
        });
    }
    Ok(())
}

fn perform_client_handshake(
    stream: &mut TcpStream,
    token: &str,
    show_only: bool,
    open_send: bool,
    is_send_client: bool,
    append_files: &[PathBuf],
) -> Result<BufReader<TcpStream>> {
    let client_nonce = uuid::Uuid::new_v4().simple().to_string();
    let init = HelloInit {
        op: "hello_init".into(),
        client_nonce: client_nonce.clone(),
    };
    writeln!(stream, "{}", serde_json::to_string(&init)?)?;
    stream.flush()?;

    let read_stream = stream.try_clone()?;
    let mut reader = BufReader::new(read_stream);
    let challenge_line = read_line_sync_limited(&mut reader, MAX_IPC_LINE_BYTES)?
        .context("daemon IPC closed before server challenge")?;
    let challenge: HelloChallenge =
        serde_json::from_str(challenge_line.trim()).context("invalid daemon IPC challenge")?;
    anyhow::ensure!(
        is_valid_nonce(&challenge.server_nonce),
        "daemon IPC returned invalid server nonce"
    );
    let expected_server_proof = compute_server_proof(token, &client_nonce, &challenge.server_nonce);
    // Reject fake/stale servers BEFORE computing or sending client_proof.
    anyhow::ensure!(
        tokens_equal(&challenge.server_proof, &expected_server_proof),
        "daemon IPC server authentication proof mismatch (possible stale endpoint)"
    );
    let auth = HelloAuth {
        op: "hello_auth".into(),
        client_proof: compute_client_proof(token, &client_nonce, &challenge.server_nonce),
        show_only,
        open_send,
        is_send_client,
        append_files: append_files.to_vec(),
    };
    writeln!(stream, "{}", serde_json::to_string(&auth)?)?;
    stream.flush()?;

    let ack_line = read_line_sync_limited(&mut reader, MAX_IPC_LINE_BYTES)?
        .context("daemon IPC closed before server acknowledgement")?;
    let ack: AuthAck =
        serde_json::from_str(ack_line.trim()).context("invalid daemon IPC acknowledgement")?;
    anyhow::ensure!(ack.ok, "daemon IPC rejected mutual authentication");
    Ok(reader)
}

/// Ask an already-running daemon to open/focus the settings window.
pub fn ping_existing_show() -> bool {
    let Some(ep) = load_endpoint() else {
        return false;
    };
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, ep.port));
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(350)) else {
        return false;
    };
    let _ = stream.set_nodelay(true);
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
    let _ = stream.set_read_timeout(Some(Duration::from_millis(800)));
    perform_client_handshake(&mut stream, &ep.token, true, false, false, &[]).is_ok()
}

/// Forward selected files to an already-open Send Window (coalescing Explorer multi-select).
pub fn ping_existing_send(files: &[PathBuf]) -> bool {
    let Some(ep) = load_endpoint() else {
        return false;
    };
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, ep.port));
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(400)) else {
        return false;
    };
    let _ = stream.set_nodelay(true);
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
    let _ = stream.set_read_timeout(Some(Duration::from_millis(800)));
    perform_client_handshake(&mut stream, &ep.token, false, true, false, files).is_ok()
}

/// Connect the GUI client to a running daemon, returning a drop-in `DaemonHandle`.
pub fn connect_client(repaint: egui::Context, is_send_client: bool) -> Result<DaemonHandle> {
    let ep = load_endpoint().context("missing daemon.ipc endpoint")?;
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, ep.port));
    connect_client_at(addr, &ep.token, repaint, is_send_client)
}

fn connect_client_at(
    addr: SocketAddr,
    token: &str,
    repaint: egui::Context,
    is_send_client: bool,
) -> Result<DaemonHandle> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(600))
        .context("failed to connect to daemon IPC")?;
    let _ = stream.set_nodelay(true);
    let _ = stream.set_write_timeout(Some(IPC_WRITE_TIMEOUT));
    let _ = stream.set_read_timeout(Some(IPC_AUTH_TIMEOUT));
    let mut reader =
        perform_client_handshake(&mut stream, token, false, false, is_send_client, &[])?;
    let _ = reader.get_ref().set_read_timeout(None);
    let (cmd_tx, mut cmd_rx) = tmpsc::channel::<DaemonCommand>(64);
    let (evt_tx, evt_rx) = mpsc::channel::<DaemonEvent>();

    let writer_flushed = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    let writer_flushed_bg = writer_flushed.clone();
    std::thread::Builder::new()
        .name("ipc-writer".into())
        .spawn(move || {
            let mut s = stream;
            while let Some(cmd) = cmd_rx.blocking_recv() {
                let is_shutdown = matches!(cmd, DaemonCommand::Shutdown);
                if let Ok(json) = serde_json::to_string(&cmd)
                    && (writeln!(s, "{json}").is_err() || s.flush().is_err())
                {
                    break;
                }
                if is_shutdown {
                    let (lock, cvar) = &*writer_flushed_bg;
                    *lock.lock().unwrap_or_else(|e| e.into_inner()) = true;
                    cvar.notify_all();
                    break;
                }
            }
            let (lock, cvar) = &*writer_flushed_bg;
            *lock.lock().unwrap_or_else(|e| e.into_inner()) = true;
            cvar.notify_all();
        })?;

    std::thread::Builder::new()
        .name("ipc-reader".into())
        .spawn(move || {
            while let Ok(Some(line)) = read_line_sync_limited(&mut reader, MAX_IPC_LINE_BYTES) {
                if let Ok(ev) = serde_json::from_str::<DaemonEvent>(&line) {
                    if evt_tx.send(ev).is_err() {
                        break;
                    }
                    repaint.request_repaint();
                }
            }
        })?;

    Ok(DaemonHandle {
        tx: cmd_tx,
        rx: evt_rx,
        is_remote_ipc: true,
        shutdown_flushed: Some(writer_flushed),
    })
}

pub fn spawn_daemon_detached() -> Result<()> {
    let exe = std::env::current_exe()?;
    let mut cmd = std::process::Command::new(exe);
    cmd.arg("--daemon");
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        // DETACHED_PROCESS | CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP
        cmd.creation_flags(0x0000_0008 | 0x0800_0000 | 0x0000_0200);
    }
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    cmd.spawn().context("spawn background daemon")?;
    Ok(())
}

fn spawn_reaped(mut cmd: std::process::Command, label: &str) {
    match cmd.spawn() {
        Ok(mut child) => {
            #[cfg(not(target_os = "windows"))]
            std::thread::spawn(move || {
                let _ = child.wait();
            });
            #[cfg(target_os = "windows")]
            let _ = &mut child;
        }
        Err(err) => tracing::warn!("{label}: {err:#}"),
    }
}

pub fn spawn_settings_window() {
    if crate::win32_window::focus_existing_window_by_title("小米互联轻量版") {
        return;
    }
    #[cfg(not(target_os = "windows"))]
    {
        // A duplicate settings process sends an IPC show request before exiting. Do not
        // spawn another process from that request while the real settings lock is held.
        let Some(guard) = crate::single_instance::acquire_settings() else {
            return;
        };
        drop(guard);
    }
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let mut cmd = std::process::Command::new(exe);
    cmd.arg("--settings");
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0000_0200);
    }
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    spawn_reaped(cmd, "failed to launch settings window");
}

/// Focus an existing Send Window or spawn a new `--send-ui` process.
/// Never calls back into `ping_existing_send` so IPC `open_send` cannot recurse.
pub fn focus_or_spawn_send_window(files: &[PathBuf]) {
    if crate::win32_window::focus_existing_window_by_title("发送文件 · 小米互联轻量版")
    {
        return;
    }
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let mut cmd = std::process::Command::new(exe);
    cmd.arg("--send-ui");
    for f in files {
        cmd.arg(f);
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0000_0200);
    }
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    spawn_reaped(cmd, "failed to launch send window");
}

pub fn spawn_send_window(files: &[PathBuf]) {
    focus_or_spawn_send_window(files);
}

struct SendClientGuard(Arc<AtomicUsize>);
impl Drop for SendClientGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

pub fn ensure_daemon_and_connect(
    repaint: egui::Context,
    is_send_client: bool,
) -> Result<DaemonHandle> {
    if let Ok(h) = connect_client(repaint.clone(), is_send_client) {
        return Ok(h);
    }
    spawn_daemon_detached()?;
    for _ in 0..30 {
        std::thread::sleep(Duration::from_millis(80));
        if let Ok(h) = connect_client(repaint.clone(), is_send_client) {
            return Ok(h);
        }
    }
    anyhow::bail!("无法连接到后台轻量服务")
}

#[cfg(test)]
mod tests {
    #[test]
    fn snapshot_replays_and_clears_pending_incoming_offers() {
        let mut snapshot = super::DaemonSnapshot::default();
        snapshot.apply(&crate::daemon::DaemonEvent::IncomingOffers(vec![
            crate::daemon::IncomingOffer {
                id: 42,
                peer: "phone".into(),
                filename: "example.txt".into(),
                file_count: 1,
                total_bytes: 12,
            },
        ]));
        assert!(snapshot.events().iter().any(|event| matches!(event, crate::daemon::DaemonEvent::IncomingOffers(items) if items.len()==1 && items[0].id==42)));
        snapshot.apply(&crate::daemon::DaemonEvent::IncomingOffers(Vec::new()));
        assert!(snapshot.events().iter().any(|event| matches!(event, crate::daemon::DaemonEvent::IncomingOffers(items) if items.is_empty())));
    }

    use super::*;

    #[test]
    fn ipc_token_comparison_matches_exact_values_only() {
        assert!(tokens_equal("abc123def456", "abc123def456"));
        assert!(!tokens_equal("abc123def456", "abc123def457"));
        assert!(!tokens_equal("abc123", "abc1234"));
        assert!(!tokens_equal("", "a"));
    }

    #[test]
    fn open_send_broadcasts_when_client_exists_and_skips_respawn() {
        let (bcast_tx, mut bcast_rx) = broadcast::channel(8);
        let snapshot = Mutex::new(DaemonSnapshot::default());
        let send_clients = AtomicUsize::new(1);
        let calls = AtomicUsize::new(0);
        let file = PathBuf::from("demo.txt");

        handle_open_send_request(
            std::slice::from_ref(&file),
            &send_clients,
            &snapshot,
            &bcast_tx,
            &|_| {
                calls.fetch_add(1, Ordering::Relaxed);
            },
        );
        // When a send window client is already connected, broadcast instead of respawning
        // (avoids recursive `--send-ui` fork loop when title focusing returns false).
        assert_eq!(calls.load(Ordering::Relaxed), 0);
        match bcast_rx.try_recv().unwrap() {
            DaemonEvent::AppendSendFiles(files) => assert_eq!(files, vec![file]),
            other => panic!("unexpected event: {other:?}"),
        }
        assert!(snapshot.lock().unwrap().pending_send_files.is_empty());

        // When no client is connected, files are queued once without duplicates.
        send_clients.store(0, Ordering::Release);
        let file2 = PathBuf::from("queued.txt");
        handle_open_send_request(
            &[file2.clone(), file2.clone()],
            &send_clients,
            &snapshot,
            &bcast_tx,
            &|_| {
                calls.fetch_add(1, Ordering::Relaxed);
            },
        );
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        assert_eq!(snapshot.lock().unwrap().pending_send_files, vec![file2]);
    }

    #[test]
    fn read_line_limited_rejects_oversized_unterminated_input() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let big = vec![b'a'; MAX_IPC_LINE_BYTES + 1024];
            let mut reader = TokioBufReader::new(big.as_slice());
            let res = read_line_limited(&mut reader, MAX_IPC_LINE_BYTES).await;
            assert!(res.is_err());

            let ok_data = b"{\"ok\":true}\n";
            let mut ok_reader = TokioBufReader::new(ok_data.as_slice());
            let line = read_line_limited(&mut ok_reader, MAX_IPC_LINE_BYTES)
                .await
                .unwrap();
            assert_eq!(line.as_deref(), Some("{\"ok\":true}\n"));
        });
    }

    #[test]
    fn line_limit_accepts_128kib_and_rejects_over_512kib() {
        let mut line_128k = vec![b'x'; 128 * 1024];
        line_128k.push(b'\n');
        let mut sync_reader = BufReader::new(line_128k.as_slice());
        assert_eq!(
            read_line_sync_limited(&mut sync_reader, MAX_IPC_LINE_BYTES)
                .unwrap()
                .map(|s| s.len()),
            Some(line_128k.len())
        );

        let mut too_big = vec![b'y'; MAX_IPC_LINE_BYTES];
        too_big.push(b'\n');
        let mut sync_big = BufReader::new(too_big.as_slice());
        assert!(read_line_sync_limited(&mut sync_big, MAX_IPC_LINE_BYTES).is_err());

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let mut async_ok = TokioBufReader::new(line_128k.as_slice());
            assert_eq!(
                read_line_limited(&mut async_ok, MAX_IPC_LINE_BYTES)
                    .await
                    .unwrap()
                    .map(|s| s.len()),
                Some(line_128k.len())
            );
            let mut async_big = TokioBufReader::new(too_big.as_slice());
            assert!(
                read_line_limited(&mut async_big, MAX_IPC_LINE_BYTES)
                    .await
                    .is_err()
            );
        });
    }

    #[test]
    fn hmac_proofs_are_domain_separated_and_distinct_per_nonce() {
        let token = "secret-ipc-token-0123456789abcdef";
        let s1 = compute_server_proof(token, "1111111111111111", "2222222222222222");
        let s2 = compute_server_proof(token, "1111111111111111", "3333333333333333");
        let c1 = compute_client_proof(token, "1111111111111111", "2222222222222222");
        assert_eq!(s1.len(), 64);
        assert_ne!(s1, s2);
        assert_ne!(s1, c1);
        assert!(!s1.contains(token));
        assert!(!c1.contains(token));
    }

    #[test]
    fn fake_server_without_token_is_rejected_before_client_sends_proof() {
        let token = "real-daemon-secret-token-abcdef01";
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();

        let fake_server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut writer = stream.try_clone().unwrap();
            let mut reader = BufReader::new(stream);
            let mut init_line = String::new();
            let n = reader.read_line(&mut init_line).unwrap();
            assert!(n > 0);
            assert!(init_line.contains("hello_init"));
            assert!(!init_line.contains(token));

            let fake = HelloChallenge {
                server_nonce: "aaaaaaaaaaaaaaaa".into(),
                server_proof: "0".repeat(64),
            };
            writeln!(writer, "{}", serde_json::to_string(&fake).unwrap()).unwrap();
            writer.flush().unwrap();

            // Client MUST close without transmitting client_proof or raw token.
            let mut second = String::new();
            let n2 = reader.read_line(&mut second).unwrap();
            (n2, second)
        });

        let mut stream = TcpStream::connect(addr).unwrap();
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let res = perform_client_handshake(&mut stream, token, false, false, false, &[]);
        drop(stream);
        assert!(res.is_err());

        let (n2, second) = fake_server.join().unwrap();
        assert_eq!(n2, 0, "client leaked auth frame to fake server: {second}");
    }

    #[test]
    fn mutual_handshake_succeeds_without_raw_token_on_wire() {
        let token = "super-secret-ipc-token-9876543210";
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();

        let recorder = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut writer = stream.try_clone().unwrap();
            let mut reader = BufReader::new(stream);

            let mut init_line = String::new();
            reader.read_line(&mut init_line).unwrap();
            let init: HelloInit = serde_json::from_str(init_line.trim()).unwrap();
            assert_eq!(init.op, "hello_init");

            let server_nonce = "fedcba9876543210".to_string();
            let challenge = HelloChallenge {
                server_proof: compute_server_proof(token, &init.client_nonce, &server_nonce),
                server_nonce: server_nonce.clone(),
            };
            let challenge_json = serde_json::to_string(&challenge).unwrap();
            writeln!(writer, "{challenge_json}").unwrap();
            writer.flush().unwrap();

            let mut auth_line = String::new();
            reader.read_line(&mut auth_line).unwrap();
            let auth: HelloAuth = serde_json::from_str(auth_line.trim()).unwrap();
            assert_eq!(auth.op, "hello_auth");
            assert!(tokens_equal(
                &auth.client_proof,
                &compute_client_proof(token, &init.client_nonce, &server_nonce)
            ));
            assert!(auth.show_only);

            let ack_json = r#"{"ok":true}"#;
            writeln!(writer, "{ack_json}").unwrap();
            writer.flush().unwrap();

            for frame in [&init_line, &challenge_json, &auth_line] {
                assert!(!frame.contains(token), "raw token leaked in frame: {frame}");
            }
        });

        let mut stream = TcpStream::connect(addr).unwrap();
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        assert!(perform_client_handshake(&mut stream, token, true, false, false, &[]).is_ok());
        recorder.join().unwrap();
    }

    #[test]
    fn run_server_mutual_auth_accepts_valid_and_rejects_wrong_token() {
        let token = "server-integration-token-12345678".to_string();
        let (cmd_tx, _cmd_rx) = tmpsc::channel(4);
        let (bcast_tx, _bcast_rx) = broadcast::channel(8);
        let snapshot = Arc::new(Mutex::new(DaemonSnapshot::default()));
        let (stop_tx, stop_rx) = watch::channel(false);

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let addr = listener.local_addr().unwrap();
            let srv_token = token.clone();
            let srv = tokio::spawn(run_server_on_listener(
                listener,
                srv_token,
                cmd_tx,
                bcast_tx,
                snapshot,
                stop_rx,
                || {},
                |_| {},
            ));

            let valid = tokio::task::spawn_blocking(move || {
                let mut stream = TcpStream::connect(addr).unwrap();
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                perform_client_handshake(&mut stream, &token, true, false, false, &[]).is_ok()
            })
            .await
            .unwrap();
            assert!(valid);

            let wrong = tokio::task::spawn_blocking(move || {
                let mut stream = TcpStream::connect(addr).unwrap();
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                perform_client_handshake(
                    &mut stream,
                    "wrong-daemon-token-12345678901234",
                    true,
                    false,
                    false,
                    &[],
                )
                .is_ok()
            })
            .await
            .unwrap();
            assert!(!wrong);

            let _ = stop_tx.send(true);
            let _ = srv.await;
        });
    }

    #[test]
    fn read_line_sync_limited_handles_eof_limits_and_invalid_utf8() {
        let mut eof = BufReader::new(&b""[..]);
        assert_eq!(read_line_sync_limited(&mut eof, 8).unwrap(), None);

        let mut exact_ok = BufReader::new(&b"abcd\n"[..]);
        assert_eq!(
            read_line_sync_limited(&mut exact_ok, 5).unwrap().as_deref(),
            Some("abcd\n")
        );

        let mut short_unterminated = BufReader::new(&b"abcd"[..]);
        assert_eq!(
            read_line_sync_limited(&mut short_unterminated, 5)
                .unwrap()
                .as_deref(),
            Some("abcd")
        );

        let mut exact_unterminated = BufReader::new(&b"abcde"[..]);
        assert!(read_line_sync_limited(&mut exact_unterminated, 5).is_err());

        let mut oversized = BufReader::new(&b"abcde\n"[..]);
        assert!(read_line_sync_limited(&mut oversized, 5).is_err());

        let mut bad_utf8 = BufReader::new(&[0xffu8, b'\n'][..]);
        assert!(read_line_sync_limited(&mut bad_utf8, 8).is_err());
    }

    #[test]
    fn connect_client_preserves_event_coalesced_with_hello_ack() {
        let token = "coalesced-ack-event-token-01234567";
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();

        let expected = "snapshot-ready";
        let mock_server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut writer = stream.try_clone().unwrap();
            let mut reader = BufReader::new(stream);

            let mut init_line = String::new();
            reader.read_line(&mut init_line).unwrap();
            let init: HelloInit = serde_json::from_str(init_line.trim()).unwrap();

            let server_nonce = "1234567890abcdef".to_string();
            let challenge = HelloChallenge {
                server_proof: compute_server_proof(token, &init.client_nonce, &server_nonce),
                server_nonce: server_nonce.clone(),
            };
            writeln!(writer, "{}", serde_json::to_string(&challenge).unwrap()).unwrap();
            writer.flush().unwrap();

            let mut auth_line = String::new();
            reader.read_line(&mut auth_line).unwrap();
            let auth: HelloAuth = serde_json::from_str(auth_line.trim()).unwrap();
            assert!(tokens_equal(
                &auth.client_proof,
                &compute_client_proof(token, &init.client_nonce, &server_nonce)
            ));

            // Write hello_ack and the initial DaemonEvent in a single write_all so the
            // client's BufReader buffers both lines together during the handshake.
            let event_json =
                serde_json::to_string(&DaemonEvent::SessionState(expected.to_string())).unwrap();
            let coalesced = format!("{{\"ok\":true}}\n{event_json}\n");
            writer.write_all(coalesced.as_bytes()).unwrap();
            writer.flush().unwrap();
        });

        let handle = connect_client_at(addr, token, egui::Context::default(), false).unwrap();
        let received = handle.rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(
            matches!(received, DaemonEvent::SessionState(ref state) if state == expected),
            "unexpected event: {received:?}"
        );
        drop(handle);
        mock_server.join().unwrap();
    }
}
