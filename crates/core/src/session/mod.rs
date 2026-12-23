//! One authenticated Physical connection, routed logical services and SDK handles.
use crate::{
    Result, discovery::DeviceEndpoint, identity::Account, protocol::capabilities::CastCapabilities,
    proximity::WifiCapabilities, transport::upgrade::DirectGroup,
};
use rand::RngCore;
use std::{
    any::{Any, TypeId},
    collections::{BTreeMap, HashMap},
    net::Ipv4Addr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize},
    },
    time::Duration,
};
use tokio::sync::{broadcast, mpsc, oneshot};

mod actor;
mod channel;
mod device;
mod handle;
mod lifecycle;
pub(crate) mod policy;

pub(crate) use crate::protocol::service::{
    CAST as CAST_SERVICE, NETWORKING, TRUST_MISHARE, TRUST_PAIR,
};
pub use crate::transport::link::LinkKind;
pub(crate) use crate::transport::link::{MEDIUM_BLE, MEDIUM_LAN, MEDIUM_LAN1, MEDIUM_P2P};
use lifecycle::Lifecycle;
pub use lifecycle::SessionState;
const INCOMING: &[&str] = &[
    crate::protocol::service::CAST,
    crate::protocol::service::CAMERA_METADATA,
    crate::protocol::service::CAMERA_P2P,
    crate::protocol::service::MISHARE_BASIC,
    crate::protocol::service::MISHARE_TRANSFER,
    crate::protocol::service::PC_MISHARE_BASIC,
    crate::protocol::service::PC_MISHARE_TRANSFER,
    crate::protocol::service::CLIPBOARD_LOCAL,
];

#[derive(Clone, Copy, Debug)]
#[repr(u32)]
pub(crate) enum SdkPlatform {
    Windows = 2,
}

#[derive(Clone, Debug)]
pub struct ConnectOptions {
    pub device_name: String,
    pub market_name: Option<String>,
    pub capabilities: CastCapabilities,
    pub wifi_capabilities: Option<WifiCapabilities>,
    /// Local P2P device MAC advertised in inbound GC-only `SERVER_QUERY` replies.
    pub p2p_device_address: Option<String>,
    pub publish_mishare: bool,
    /// Publish the notification service used by the phone's device-info filter.
    pub publish_notifications: bool,
    /// Protocol region. None follows the authenticated peer's advertised region.
    pub build_region: Option<String>,
    pub timeout: Duration,
    /// Release a dead Physical link after this long without receiving traffic.
    pub idle_timeout: Duration,
}
impl Default for ConnectOptions {
    fn default() -> Self {
        Self {
            device_name: crate::DEFAULT_DEVICE_NAME.into(),
            market_name: None,
            capabilities: CastCapabilities {
                support_text_paste: Some(false),
                ..Default::default()
            },
            wifi_capabilities: None,
            p2p_device_address: None,
            publish_mishare: true,
            publish_notifications: true,
            build_region: None,
            timeout: Duration::from_secs(30),
            idle_timeout: Duration::from_secs(18),
        }
    }
}

#[derive(Clone, Debug)]
pub enum SessionEvent {
    State(SessionState),
    Phase(String),
    /// A stage failed; consumers should surface the concrete reason.
    Failed {
        stage: String,
        reason: String,
    },
    Networking {
        module: u8,
        data: Vec<u8>,
    },
    LinkUpgrade {
        local: u8,
        remote: u8,
        full: u32,
        outgoing: bool,
        frame: Vec<u8>,
    },
    LinkUpgradeFailed {
        full: u32,
        reason: String,
    },
    Disconnected(String),
}
#[derive(Clone, Debug)]
pub enum ChannelEvent {
    Data(Vec<u8>),
    Closed(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PeerLanInfo {
    pub ip: Ipv4Addr,
    pub port: u16,
    pub ssid: Option<String>,
}

#[derive(Clone)]
pub struct Session {
    inner: Arc<SessionInner>,
}
struct SessionInner {
    log_id: String,
    account: Account,
    endpoint: DeviceEndpoint,
    route: Mutex<(Ipv4Addr, Ipv4Addr)>,
    p2p_link: Mutex<Option<DirectGroup>>,
    lifecycle: Arc<Lifecycle>,
    close: tokio::sync::Mutex<()>,
    options: ConnectOptions,
    commands: mpsc::Sender<Command>,
    events: broadcast::Sender<SessionEvent>,
    peer_short: Mutex<String>,
    peer_lan: Mutex<Option<PeerLanInfo>>,
    peer_lan_port: Mutex<Option<u16>>,
    peer_services: Mutex<BTreeMap<String, Vec<u8>>>,
    region: Mutex<String>,
    #[allow(dead_code)]
    cast: Arc<CastPool>,
    #[allow(dead_code)]
    extensions: Mutex<HashMap<TypeId, Arc<dyn Any + Send + Sync>>>,
}

#[derive(Clone)]
pub struct Channel {
    inner: Arc<ChannelInner>,
    lease: Option<Arc<CastLease>>,
}
#[derive(Default)]
struct CastPool {
    #[allow(dead_code)]
    current: tokio::sync::Mutex<Option<Arc<CastShared>>>,
}
struct CastShared {
    channel: Channel,
    users: AtomicUsize,
}
struct CastLease {
    shared: Arc<CastShared>,
    released: AtomicBool,
    initial: Mutex<Option<broadcast::Receiver<ChannelEvent>>>,
    runtime: tokio::runtime::Handle,
}

struct ChannelInner {
    id: u32,
    generation: u64,
    service: String,
    link_kind: LinkKind,
    local_ip: Ipv4Addr,
    peer_ip: Ipv4Addr,
    commands: mpsc::Sender<MediaCommand>,
    stop_tx: tokio::sync::watch::Sender<bool>,
    control: mpsc::Sender<Command>,
    events: broadcast::Sender<ChannelEvent>,
    initial: Mutex<Option<broadcast::Receiver<ChannelEvent>>>,
    closed: AtomicBool,
    pending_bytes: Arc<AtomicUsize>,
    last_activity: Mutex<std::time::Instant>,
}

struct PendingBytesGuard {
    counter: Arc<AtomicUsize>,
    bytes: usize,
}

impl Drop for PendingBytesGuard {
    fn drop(&mut self) {
        self.counter
            .fetch_sub(self.bytes, std::sync::atomic::Ordering::AcqRel);
    }
}

pub(crate) struct UpgradePhysicalParams {
    pub(crate) io: crate::transport::lan::PhysicalIo,
    pub(crate) medium: u64,
    pub(crate) full: u32,
    pub(crate) introduction: Vec<u8>,
    pub(crate) tunnel_port: Option<u16>,
    pub(crate) local: Ipv4Addr,
    pub(crate) peer: Ipv4Addr,
    pub(crate) timeout: Duration,
}

enum Command {
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    BeginLinkUpgrade {
        query: Vec<u8>,
        timeout: Duration,
        reply: oneshot::Sender<Result<u32>>,
    },
    #[cfg_attr(not(any(target_os = "windows", target_os = "linux")), allow(dead_code))]
    CancelLinkUpgrade {
        full: u32,
        reply: oneshot::Sender<Result<()>>,
    },
    #[allow(dead_code)]
    CancelActiveLinkUpgrade {
        reply: oneshot::Sender<Result<()>>,
    },
    #[cfg_attr(not(any(target_os = "windows", target_os = "linux")), allow(dead_code))]
    UpgradePhysical {
        params: UpgradePhysicalParams,
        reply: oneshot::Sender<Result<()>>,
    },
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    RetireSecondary {
        reason: String,
        reply: oneshot::Sender<Result<()>>,
    },
    Open {
        service: String,
        trust: u32,
        platform: SdkPlatform,
        user_data: String,
        reply: oneshot::Sender<Result<Channel>>,
    },
    Accept {
        service: String,
        reply: oneshot::Sender<Result<Channel>>,
    },
    Networking {
        module: u8,
        data: Vec<u8>,
        reply: oneshot::Sender<Result<()>>,
    },
    SetService {
        app: String,
        name: String,
        data: Option<Vec<u8>>,
        reply: oneshot::Sender<Result<()>>,
    },
    SetClipboardActive {
        active: bool,
        reply: oneshot::Sender<()>,
    },
    CloseChannel(u32, bool, oneshot::Sender<Result<()>>),
    RetrySdk {
        full: u32,
    },
    Close(oneshot::Sender<Result<()>>),
}
enum MediaCommand {
    Send(Vec<u8>, PendingBytesGuard, oneshot::Sender<Result<()>>),
    Stop,
}
enum MediaEvent {
    Ready {
        full: u32,
        generation: u64,
        channel: Channel,
    },
    Failed {
        full: u32,
        generation: u64,
        reason: String,
    },
}

fn random_id() -> u32 {
    let mut id = rand::random::<u32>();
    if id == 0 {
        id = 1;
    }
    id
}
fn random_key() -> Vec<u8> {
    let mut key = vec![0; 32];
    rand::thread_rng().fill_bytes(&mut key);
    key
}

/// Resolves once `cancelled` observes `true`.
/// If the sender is dropped while the value is still `false`, pends forever so
/// `tokio::select!` does not spuriously cancel on a dummy receiver.
pub(crate) async fn wait_cancelled(cancelled: &mut tokio::sync::watch::Receiver<bool>) {
    if *cancelled.borrow_and_update() {
        return;
    }
    loop {
        if cancelled.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
        if *cancelled.borrow_and_update() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::wait_cancelled;
    use std::time::Duration;

    #[tokio::test]
    async fn wait_cancelled_resolves_immediately_when_already_true() {
        let (_tx, mut rx) = tokio::sync::watch::channel(true);
        tokio::time::timeout(Duration::from_millis(50), wait_cancelled(&mut rx))
            .await
            .expect("already-true channel should resolve immediately");
    }

    #[tokio::test]
    async fn wait_cancelled_ignores_false_and_resolves_on_true() {
        let (tx, mut rx) = tokio::sync::watch::channel(false);
        let waiter = tokio::spawn(async move {
            wait_cancelled(&mut rx).await;
        });
        tx.send_replace(false);
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!waiter.is_finished());
        tx.send_replace(true);
        tokio::time::timeout(Duration::from_millis(100), waiter)
            .await
            .expect("should resolve on true")
            .expect("task should not panic");
    }

    #[tokio::test]
    async fn wait_cancelled_does_not_spuriously_trigger_when_sender_dropped_false() {
        let (tx, mut rx) = tokio::sync::watch::channel(false);
        drop(tx);
        let result = tokio::time::timeout(Duration::from_millis(30), wait_cancelled(&mut rx)).await;
        assert!(result.is_err(), "dropped false sender must not cancel");
    }
}
