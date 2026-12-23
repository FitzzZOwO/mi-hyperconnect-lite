//! MiExpress sender (LAN and Wi-Fi Direct) and SDK control messages.

use std::{
    net::{Ipv4Addr, SocketAddr},
    path::PathBuf,
    time::Duration,
};

use anyhow::{Context, bail, ensure};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::broadcast,
    time::Instant,
};

use super::{
    MiShare, Outgoing, TRANSFER_SERVICE, TaskContext, TransferEvent, TransferSummary,
    TransferredFile, prepare_outgoing,
};
use crate::{
    Result,
    protocol::messages::{
        express,
        mishare::{
            self, FileSendEnvelope, FileSendRequestResponseBody, TAG_CANCEL, TAG_CANCEL_RESPONSE,
            TAG_COMPLETE_RESPONSE, TAG_REQUEST_RESPONSE,
        },
    },
    session::{Channel, ChannelEvent},
};
use prost::Message as _;

pub(super) const SETUP_TIMEOUT: Duration = Duration::from_secs(15);
pub(super) const REPLY_TIMEOUT: Duration = Duration::from_secs(60);
#[cfg(target_os = "linux")]
const P2P_OFFER_TIMEOUT: Duration = Duration::from_secs(5);
#[cfg(target_os = "linux")]
const P2P_JOIN_WAIT_TIMEOUT: Duration = Duration::from_secs(20);
const CHUNK_SIZE: usize = 256 * 1024;
const MAX_CONTROL_SIZE: usize = 16 * 1024 * 1024;
const TRICKLE_WINDOW: Duration = Duration::from_secs(30);
const MIN_TRANSFER_BYTES_PER_SEC: u64 = 16 * 1024;
const MIN_BYTES_PER_WINDOW: u64 = TRICKLE_WINDOW.as_secs() * MIN_TRANSFER_BYTES_PER_SEC;

#[cfg(target_os = "linux")]
struct SecondaryP2pGuard {
    session: crate::session::Session,
    active: bool,
}

#[cfg(target_os = "linux")]
impl SecondaryP2pGuard {
    fn new(session: crate::session::Session, active: bool) -> Self {
        Self { session, active }
    }

    async fn retire(&mut self, reason: &str) {
        if self.active {
            self.active = false;
            let _ = self.session.retire_secondary(reason).await;
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for SecondaryP2pGuard {
    fn drop(&mut self) {
        if self.active {
            self.active = false;
            let sess = self.session.clone();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    let _ = sess.retire_secondary("outbound P2P send dropped").await;
                });
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
struct SecondaryP2pGuard;

#[cfg(not(target_os = "linux"))]
impl SecondaryP2pGuard {
    async fn retire(&mut self, _reason: &str) {}
}

#[cfg(target_os = "linux")]
async fn try_upgrade_send_to_p2p(session: &crate::session::Session, context: &TaskContext) -> bool {
    if session.link_kind() == Some(crate::session::LinkKind::Direct) || !session.supports_p2p_gc() {
        return false;
    }
    let address = session.p2p_device_address().unwrap_or("02:00:00:00:00:00");
    let query = crate::protocol::messages::upgrade::query(
        address,
        crate::protocol::messages::upgrade::UpgradeMedium::P2p,
    );
    let mut events = session.events();
    let full = match session.begin_link_upgrade(&query, P2P_OFFER_TIMEOUT).await {
        Ok(full) => full,
        Err(err) => {
            tracing::info!("[mishare send] P2P upgrade unavailable, using LAN: {err:#}");
            return false;
        }
    };
    tracing::info!(
        "[mishare send] session={} requested outbound P2P upgrade (GC-only) full={full}",
        session.log_id()
    );
    let mut saw_offer = false;
    let mut deadline = Instant::now() + P2P_OFFER_TIMEOUT;
    loop {
        if session.link_kind() == Some(crate::session::LinkKind::Direct) {
            if !saw_offer {
                let _ = session.cancel_link_upgrade(full).await;
                return false;
            }
            tracing::info!(
                "[mishare send] session={} P2P upgrade ready full={full}",
                session.log_id()
            );
            return true;
        }
        let now = Instant::now();
        if now >= deadline {
            tracing::info!(
                "[mishare send] session={} P2P upgrade timed out (saw_offer={saw_offer}), falling back to LAN",
                session.log_id()
            );
            let _ = session.cancel_link_upgrade(full).await;
            if saw_offer && session.link_kind() == Some(crate::session::LinkKind::Direct) {
                let _ = session
                    .retire_secondary("outbound P2P upgrade timed out after commit")
                    .await;
            }
            return false;
        }
        let remain = deadline - now;
        tokio::select! {
            biased;
            _ = context.cancelled() => {
                let _ = session.cancel_link_upgrade(full).await;
                if saw_offer && session.link_kind() == Some(crate::session::LinkKind::Direct) {
                    let _ = session.retire_secondary("outbound P2P upgrade cancelled").await;
                }
                return false;
            }
            _ = tokio::time::sleep(remain) => {
                tracing::info!(
                    "[mishare send] session={} P2P upgrade timed out (saw_offer={saw_offer}), falling back to LAN",
                    session.log_id()
                );
                let _ = session.cancel_link_upgrade(full).await;
                if saw_offer && session.link_kind() == Some(crate::session::LinkKind::Direct) {
                    let _ = session
                        .retire_secondary("outbound P2P upgrade timed out after commit")
                        .await;
                }
                return false;
            }
            ev = events.recv() => match ev {
                Ok(crate::session::SessionEvent::LinkUpgrade { full: ev_full, frame, .. })
                    if ev_full == full =>
                {
                    if matches!(
                        crate::protocol::messages::upgrade::UpgradeOffer::decode(&frame),
                        Ok(Some(offer)) if offer.medium.is_p2p()
                    ) {
                        saw_offer = true;
                        deadline = Instant::now() + P2P_JOIN_WAIT_TIMEOUT;
                    }
                }
                Ok(crate::session::SessionEvent::State(crate::session::SessionState::Active {
                    kind: crate::session::LinkKind::Direct,
                })) => {
                    if !saw_offer {
                        let _ = session.cancel_link_upgrade(full).await;
                        return false;
                    }
                    tracing::info!(
                        "[mishare send] session={} P2P upgrade active full={full}",
                        session.log_id()
                    );
                    return true;
                }
                Ok(crate::session::SessionEvent::LinkUpgradeFailed { full: ev_full, reason })
                    if ev_full == full =>
                {
                    tracing::info!(
                        "[mishare send] session={} P2P upgrade rejected/failed ({reason}), falling back to LAN",
                        session.log_id()
                    );
                    return false;
                }
                Ok(crate::session::SessionEvent::Disconnected(_))
                | Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                    return false;
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                _ => {}
            }
        }
    }
}

impl MiShare {
    pub(super) async fn send_express(
        &self,
        paths: Vec<PathBuf>,
        context: &TaskContext,
    ) -> Result<TransferSummary> {
        let start = Instant::now();
        context.emit(TransferEvent::WaitingForPhone);
        // Upgrade outbound sends on Linux to Wi-Fi Direct P2P (GC-only, phone stays GO) so
        // MiExpress TCP bypasses the LAN router; falls back to LAN on timeout/rejection.
        #[cfg(target_os = "linux")]
        let mut p2p_guard = {
            let upgraded = try_upgrade_send_to_p2p(&self.session, context).await;
            SecondaryP2pGuard::new(self.session.clone(), upgraded)
        };
        #[cfg(not(target_os = "linux"))]
        let mut p2p_guard = SecondaryP2pGuard;
        let initial_link = express::initial_link();
        // Overlap SHA-256 manifest hashing with MiExpress control-channel & TCP handshake
        // so large files start transferring with minimal pre-send delay.
        let open_and_handshake = async {
            let channel = tokio::select! {
                biased;
                _ = context.cancelled() => bail!("file transfer task cancelled"),
                result = self.session.open_channel_with_data(
                    TRANSFER_SERVICE,
                    crate::session::TRUST_MISHARE,
                    self.session.sdk_platform(),
                    &initial_link,
                ) => result?,
            };
            tracing::info!(
                "[mishare send] session={} MiExpress control channel ready link={} channel={} elapsed_ms={}",
                self.session.log_id(),
                channel.link_kind(),
                channel.id(),
                start.elapsed().as_millis()
            );
            let mut control = Control::new(channel.clone());
            match control
                .connect_data(channel.local_ip(), channel.peer_ip(), context)
                .await
            {
                Ok(data) => Ok((channel, control, data)),
                Err(err) => {
                    let _ = channel.close().await;
                    Err(err)
                }
            }
        };
        let prepare_fut = prepare_outgoing(paths, &self.device_name, context);
        let (outgoing, (channel, mut control, mut data)) =
            match tokio::join!(prepare_fut, open_and_handshake) {
                (Ok(out), Ok(conn)) => (out, conn),
                (Err(e), Ok((channel, _, _))) => {
                    let _ = channel.close().await;
                    p2p_guard.retire("outbound P2P send prepare failed").await;
                    return Err(e);
                }
                (_, Err(e)) => {
                    p2p_guard.retire("outbound P2P send setup failed").await;
                    return Err(e);
                }
            };
        if let Err(error) = context.check_cancel() {
            let _ = channel.close().await;
            p2p_guard.retire("outbound P2P send cancelled").await;
            return Err(error);
        }
        tracing::info!(
            "[mishare send] ready to offer files={} setup_elapsed_ms={}",
            outgoing.files.len(),
            start.elapsed().as_millis()
        );
        let result = send_files(&mut control, &mut data, outgoing, context).await;
        if let Err(error) = channel.close().await {
            tracing::debug!("[mishare send] close MiExpress channel: {error:#}");
        }
        p2p_guard.retire("outbound P2P send completed").await;
        result
    }
}

async fn send_files(
    control: &mut Control,
    data: &mut DataSockets,
    outgoing: Outgoing,
    context: &TaskContext,
) -> Result<TransferSummary> {
    let result = async {
        context.emit(TransferEvent::Offer(
            outgoing
                .files
                .iter()
                .map(|(info, _)| info.clone())
                .collect(),
        ));
        control.send_bytes(&outgoing.offer_bytes).await?;
        let reply = control.wait_message(TAG_REQUEST_RESPONSE, context).await?;
        let response = FileSendRequestResponseBody::decode(reply.body())?;
        ensure!(
            response.request_id() == 0 || response.request_id() == outgoing.request_id,
            "phone acknowledged a different transfer request"
        );
        ensure!(
            response.reject_reason() == 0,
            "phone rejected file transfer ({})",
            response.reject_reason()
        );
        tracing::info!(
            "[mishare send] MiExpress offer accepted: files={}",
            outgoing.files.len()
        );

        let total = outgoing.files.iter().map(|(info, _)| info.size).sum();
        let count = outgoing.files.len();
        let mut files = Vec::with_capacity(count);
        let mut buffer = vec![0; CHUNK_SIZE];
        let mut transferred = 0;
        let stream_start = Instant::now();
        for (index, (info, path)) in outgoing.files.into_iter().enumerate() {
            context.check_cancel()?;
            let id = i32::try_from(index + 1)?;
            let length = i64::try_from(info.size).context("file size exceeds MiExpress limit")?;
            let mut source = tokio::fs::File::open(&path)
                .await
                .with_context(|| format!("failed to open file {}", path.display()))?;
            control
                .send_stream(id, length, &info.name, &info.id)
                .await?;
            let mode = control.wait_stream_begin(id, context).await?;
            let mut offset = 0;
            let mut last_progress = Instant::now();
            let mut rate_window_start = Instant::now();
            let mut rate_window_bytes: u64 = 0;
            while offset < length {
                context.check_cancel()?;
                let limit = (length - offset).min(buffer.len() as i64) as usize;
                let read = source.read(&mut buffer[..limit]).await?;
                ensure!(
                    read != 0,
                    "file size changed during transfer: {}",
                    info.name
                );
                data.send(mode, id, offset, &buffer[..read], context)
                    .await?;
                offset += read as i64;
                transferred += read as u64;
                rate_window_bytes = rate_window_bytes.saturating_add(read as u64);
                if rate_window_start.elapsed() >= TRICKLE_WINDOW && offset < length {
                    ensure!(
                        rate_window_bytes >= MIN_BYTES_PER_WINDOW,
                        "MiExpress send transfer stalled (transfer rate too low)"
                    );
                    rate_window_start = Instant::now();
                    rate_window_bytes = 0;
                }
                if last_progress.elapsed() >= Duration::from_millis(80) || offset == length {
                    context.emit(TransferEvent::Progress {
                        filename: info.name.clone(),
                        transferred,
                        total,
                        file_index: index + 1,
                        file_count: count,
                    });
                    last_progress = Instant::now();
                }
            }
            data.flush_lanes(context).await?;
            data.send_eof(id, offset, context).await?;
            control.wait_stream_end(id, context).await?;
            let file = TransferredFile { info, path };
            context.emit(TransferEvent::FileComplete(file.clone()));
            files.push(file);
        }

        control
            .send_bytes(&mishare::complete_request(outgoing.request_id, None))
            .await?;
        control.wait_message(TAG_COMPLETE_RESPONSE, context).await?;
        let ms = stream_start.elapsed().as_millis().max(1);
        let mbps = (transferred as f64 / (1024.0 * 1024.0)) / (ms as f64 / 1000.0);
        tracing::info!(
            "[mishare send] finished files={} bytes={} elapsed_ms={ms} speed_mbs={mbps:.2}",
            files.len(),
            transferred
        );
        Ok(TransferSummary {
            files,
            bytes: transferred,
        })
    }
    .await;
    if result.is_err() {
        let cancel = mishare::cancel_request(outgoing.request_id);
        let _ = tokio::time::timeout(Duration::from_secs(1), control.send_bytes(&cancel)).await;
    }
    result
}

pub(super) struct Control {
    channel: Channel,
    incoming: broadcast::Receiver<ChannelEvent>,
    serial: i32,
    fragments: Option<(i32, Vec<u8>)>,
}

pub(super) enum Reply {
    Handshake { port: u16, lanes: u8, key: [u8; 16] },
    Message(FileSendEnvelope),
    StreamSend { id: i32, length: i64, tag: String },
    StreamBegin { id: i32, mode: i32 },
    StreamEnd { id: i32, result: i32 },
}

#[derive(Clone, Copy)]
enum StreamMode {
    Ordered,
    Parallel,
}

impl Control {
    pub(super) fn new(channel: Channel) -> Self {
        Self {
            incoming: channel.subscribe(),
            channel,
            serial: 0,
            fragments: None,
        }
    }

    fn next_serial(&mut self) -> i32 {
        let serial = self.serial;
        self.serial = self.serial.wrapping_add(1);
        serial
    }

    pub(super) async fn send_bytes(&mut self, payload: &[u8]) -> Result<()> {
        let serial = self.next_serial();
        self.channel.send(&express::bytes(serial, payload)).await
    }

    async fn send_stream(&mut self, id: i32, length: i64, name: &str, tag: &str) -> Result<()> {
        let serial = self.next_serial();
        self.channel
            .send(&express::stream_send(serial, id, length, name, tag))
            .await
    }

    pub(super) async fn begin_receive(&mut self, id: i32) -> Result<()> {
        let serial = self.next_serial();
        self.channel
            .send(&express::stream_begin(serial, id, 2))
            .await
    }

    pub(super) async fn end_receive(&mut self, id: i32) -> Result<()> {
        let serial = self.next_serial();
        self.channel.send(&express::stream_end(serial, id)).await
    }

    pub(super) async fn wait_peer_close(&mut self, wait: Duration) {
        let _ = tokio::time::timeout(wait, async {
            loop {
                match self.incoming.recv().await {
                    Ok(ChannelEvent::Closed(_)) | Err(broadcast::error::RecvError::Closed) => break,
                    Ok(ChannelEvent::Data(_)) | Err(broadcast::error::RecvError::Lagged(_)) => {}
                }
            }
        })
        .await;
    }

    async fn connect_data(
        &mut self,
        local: Ipv4Addr,
        peer: Ipv4Addr,
        context: &TaskContext,
    ) -> Result<DataSockets> {
        let Reply::Handshake { port, lanes, key } =
            self.next(context, Instant::now() + SETUP_TIMEOUT).await?
        else {
            bail!("first MiExpress message from phone was not a TCP handshake");
        };
        ensure!(
            (1..=16).contains(&lanes),
            "phone negotiated invalid MiExpress TCP lane count: {lanes}"
        );
        tracing::info!(
            "[mishare send] MiExpress TCP handshake received: local={local} peer={peer}:{port} lanes={lanes}"
        );
        let sockets = tokio::select! {
            _ = context.cancelled() => bail!("file transfer task cancelled"),
            result = tokio::time::timeout(SETUP_TIMEOUT, async {
                let mut sockets = Vec::with_capacity(lanes.into());
                for _ in 0..lanes {
                    let socket = crate::transport::net_bypass::bind_tcp_to_local(local)?;
                    let stream = socket.connect(SocketAddr::from((peer, port))).await?;
                    stream.set_nodelay(true)?;
                    sockets.push(stream);
                }
                Ok::<_, std::io::Error>(sockets)
            }) => result.context("timed out connecting MiExpress TCP channel")?.context("failed to connect MiExpress TCP channel")?,
        };
        tracing::info!("[mishare send] MiExpress TCP connected: lanes={lanes}");
        DataSockets::new(key, sockets)
    }

    pub(super) async fn wait_message(
        &mut self,
        tag: u64,
        context: &TaskContext,
    ) -> Result<FileSendEnvelope> {
        let deadline = Instant::now() + REPLY_TIMEOUT;
        loop {
            if let Reply::Message(message) = self.next(context, deadline).await? {
                ensure!(
                    message.tag() as u64 == tag,
                    "unexpected transfer message {} from phone, expected {tag}",
                    message.tag()
                );
                return Ok(message);
            }
        }
    }

    async fn wait_stream_begin(
        &mut self,
        stream: i32,
        context: &TaskContext,
    ) -> Result<StreamMode> {
        let deadline = Instant::now() + REPLY_TIMEOUT;
        loop {
            match self.next(context, deadline).await? {
                Reply::StreamBegin { id, mode } if id == stream => {
                    tracing::info!("[mishare send] MiExpress stream accepted: id={id} mode={mode}");
                    return match mode {
                        1 => Ok(StreamMode::Ordered),
                        2 => Ok(StreamMode::Parallel),
                        _ => bail!("phone selected unsupported MiExpress stream mode {mode}"),
                    };
                }
                Reply::StreamEnd { id, result } if id == stream => {
                    bail!("phone ended file stream {id} early ({result})");
                }
                _ => {}
            }
        }
    }

    async fn wait_stream_end(&mut self, stream: i32, context: &TaskContext) -> Result<()> {
        let deadline = Instant::now() + REPLY_TIMEOUT;
        loop {
            if let Reply::StreamEnd { id, result } = self.next(context, deadline).await?
                && id == stream
            {
                ensure!(
                    result == 1,
                    "phone reported file stream {id} failure ({result})"
                );
                return Ok(());
            }
        }
    }

    pub(super) async fn next(&mut self, context: &TaskContext, deadline: Instant) -> Result<Reply> {
        loop {
            let bytes = tokio::select! {
                event = self.incoming.recv() => match event {
                    Ok(ChannelEvent::Data(bytes)) => bytes,
                    Ok(ChannelEvent::Closed(reason)) => {
                        bail!("MiExpress control channel closed: {reason}")
                    }
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        self.fragments = None;
                        tracing::warn!(
                            "[mishare] MiExpress control receiver lagged; skipped {skipped} event(s)"
                        );
                        continue;
                    }
                    Err(err @ broadcast::error::RecvError::Closed) => return Err(err.into()),
                },
                _ = context.cancelled() => bail!("file transfer task cancelled"),
                _ = tokio::time::sleep_until(deadline) => bail!("timed out waiting for phone MiExpress message"),
            };
            match express::Event::decode(&bytes)? {
                express::Event::Handshake { port, lanes, key } => {
                    return Ok(Reply::Handshake { port, lanes, key });
                }
                express::Event::StreamBegin { id, mode } => {
                    return Ok(Reply::StreamBegin { id, mode });
                }
                express::Event::StreamSend { id, length, tag } => {
                    return Ok(Reply::StreamSend {
                        id,
                        length,
                        tag: tag.to_owned(),
                    });
                }
                express::Event::Streamlet { .. } => {
                    bail!("unexpected MiExpress file chunk received on SDK control channel");
                }
                express::Event::StreamEnd { id, result } => {
                    return Ok(Reply::StreamEnd { id, result });
                }
                express::Event::Other(kind) => {
                    tracing::info!("[mishare] MiExpress event kind={kind}")
                }
                express::Event::Bytes {
                    serial,
                    data,
                    finished,
                } => {
                    let mut packet = match self.fragments.take() {
                        Some((previous, buffer)) if previous == serial => buffer,
                        _ => Vec::new(),
                    };
                    ensure!(
                        packet
                            .len()
                            .checked_add(data.len())
                            .is_some_and(|n| n <= MAX_CONTROL_SIZE),
                        "MiExpress control message too large"
                    );
                    packet.extend_from_slice(data);
                    if finished {
                        let message = FileSendEnvelope::decode(packet.as_slice())?;
                        ensure!(
                            !matches!(message.tag() as u64, TAG_CANCEL | TAG_CANCEL_RESPONSE),
                            "phone cancelled transfer"
                        );
                        return Ok(Reply::Message(message));
                    }
                    self.fragments = Some((serial, packet));
                }
            }
        }
    }
}

enum LaneMsg {
    Chunk { id: i32, offset: i64, data: Vec<u8> },
    Flush(tokio::sync::oneshot::Sender<Result<()>>),
}

struct DataSockets {
    lanes: Vec<tokio::sync::mpsc::Sender<LaneMsg>>,
    failed: std::sync::Arc<std::sync::atomic::AtomicBool>,
    first_error: std::sync::Arc<std::sync::Mutex<Option<String>>>,
    next: usize,
}

impl DataSockets {
    fn new(key: [u8; 16], sockets: Vec<TcpStream>) -> Result<Self> {
        let cipher = std::sync::Arc::new(express::new_cipher(&key)?);
        let failed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let first_error = std::sync::Arc::new(std::sync::Mutex::new(None::<String>));
        let mut lanes = Vec::with_capacity(sockets.len());
        for mut socket in sockets {
            let (tx, mut rx) = tokio::sync::mpsc::channel::<LaneMsg>(4);
            let cipher_c = cipher.clone();
            let failed_c = failed.clone();
            let err_c = first_error.clone();
            tokio::spawn(async move {
                let mut last_err: Option<anyhow::Error> = None;
                let record_failure =
                    |err: anyhow::Error,
                     last: &mut Option<anyhow::Error>,
                     failed_flag: &std::sync::atomic::AtomicBool,
                     shared: &std::sync::Mutex<Option<String>>| {
                        let msg = format!("{err:#}");
                        let mut g = shared.lock().unwrap_or_else(|e| e.into_inner());
                        if g.is_none() {
                            *g = Some(msg);
                        }
                        drop(g);
                        failed_flag.store(true, std::sync::atomic::Ordering::Release);
                        *last = Some(err);
                    };
                while let Some(msg) = rx.recv().await {
                    match msg {
                        LaneMsg::Chunk { id, offset, data } => {
                            if last_err.is_some()
                                || failed_c.load(std::sync::atomic::Ordering::Acquire)
                            {
                                break;
                            }
                            let pkt =
                                match express::tcp_packet_with_cipher(&cipher_c, id, offset, &data)
                                {
                                    Ok(p) => p,
                                    Err(e) => {
                                        record_failure(e, &mut last_err, &failed_c, &err_c);
                                        break;
                                    }
                                };
                            match tokio::time::timeout(SETUP_TIMEOUT, socket.write_all(&pkt)).await
                            {
                                Ok(Ok(())) => {}
                                Ok(Err(e)) => {
                                    record_failure(
                                        anyhow::Error::from(e)
                                            .context("MiExpress TCP write failed"),
                                        &mut last_err,
                                        &failed_c,
                                        &err_c,
                                    );
                                    break;
                                }
                                Err(e) => {
                                    record_failure(
                                        anyhow::Error::from(e)
                                            .context("MiExpress TCP write timed out"),
                                        &mut last_err,
                                        &failed_c,
                                        &err_c,
                                    );
                                    break;
                                }
                            }
                        }
                        LaneMsg::Flush(done) => {
                            let res = match last_err.take() {
                                Some(e) => Err(e),
                                None => Ok(()),
                            };
                            let _ = done.send(res);
                        }
                    }
                }
                if let Some(err) = last_err {
                    let mut g = err_c.lock().unwrap_or_else(|e| e.into_inner());
                    if g.is_none() {
                        *g = Some(format!("{err:#}"));
                    }
                    failed_c.store(true, std::sync::atomic::Ordering::Release);
                }
            });
            lanes.push(tx);
        }
        Ok(Self {
            lanes,
            failed,
            first_error,
            next: 0,
        })
    }

    fn check_failed(&self) -> Result<()> {
        if self.failed.load(std::sync::atomic::Ordering::Acquire) {
            let reason = self
                .first_error
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
                .unwrap_or_else(|| "MiExpress TCP lane failed".into());
            bail!("{reason}");
        }
        Ok(())
    }

    async fn send(
        &mut self,
        mode: StreamMode,
        id: i32,
        offset: i64,
        bytes: &[u8],
        context: &TaskContext,
    ) -> Result<()> {
        self.check_failed()?;
        let index = match mode {
            StreamMode::Ordered => 0,
            StreamMode::Parallel => {
                let index = self.next;
                self.next = (index + 1) % self.lanes.len();
                index
            }
        };
        let tx = &self.lanes[index];
        tokio::select! {
            _ = context.cancelled() => bail!("file transfer task cancelled"),
            res = tx.send(LaneMsg::Chunk { id, offset, data: bytes.to_vec() }) => {
                if res.is_err() {
                    self.check_failed()?;
                    bail!("MiExpress TCP lane writer closed");
                }
                Ok(())
            }
        }
    }

    async fn flush_lanes(&self, context: &TaskContext) -> Result<()> {
        self.check_failed()?;
        for tx in &self.lanes {
            let (done_tx, done_rx) = tokio::sync::oneshot::channel();
            tokio::select! {
                _ = context.cancelled() => bail!("file transfer task cancelled"),
                res = tx.send(LaneMsg::Flush(done_tx)) => {
                    if res.is_err() {
                        self.check_failed()?;
                        bail!("MiExpress TCP lane writer closed");
                    }
                }
            }
            tokio::select! {
                _ = context.cancelled() => bail!("file transfer task cancelled"),
                res = done_rx => {
                    if res.is_err() {
                        self.check_failed()?;
                        bail!("MiExpress TCP lane flush interrupted");
                    }
                    if let Ok(inner) = res {
                        inner?;
                    }
                }
            }
        }
        Ok(())
    }

    async fn send_eof(&mut self, id: i32, offset: i64, context: &TaskContext) -> Result<()> {
        self.send(StreamMode::Ordered, id, offset, &[], context)
            .await?;
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        tokio::select! {
            _ = context.cancelled() => bail!("file transfer task cancelled"),
            res = self.lanes[0].send(LaneMsg::Flush(done_tx)) => {
                if res.is_err() {
                    self.check_failed()?;
                    bail!("MiExpress TCP lane writer closed");
                }
            }
        }
        tokio::select! {
            _ = context.cancelled() => bail!("file transfer task cancelled"),
            res = done_rx => {
                match res {
                    Ok(inner) => inner,
                    Err(_) => {
                        self.check_failed()?;
                        bail!("MiExpress TCP EOF flush interrupted");
                    }
                }
            }
        }
    }
}
