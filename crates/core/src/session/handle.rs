//! Session lifecycle, logical channel requests and CAST ownership.
use super::actor::PhysicalActor;
use super::{
    CastLease, CastPool, CastShared, Channel, Command, ConnectOptions, INCOMING, SdkPlatform,
    Session, SessionEvent, SessionInner, wait_cancelled,
};
use crate::transport::{
    link::{self, Link},
    upgrade::DirectGroup,
};
use crate::{Result, discovery::DeviceEndpoint, identity::Account};
use anyhow::{Context, ensure};
use std::{
    any::{Any, TypeId},
    collections::{BTreeMap, HashMap},
    net::Ipv4Addr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::sync::{broadcast, mpsc, oneshot};

impl Session {
    /// Succeeds only after authenticated Networking Reply.status=0.
    pub async fn connect(
        account: &Account,
        endpoint: &DeviceEndpoint,
        options: ConnectOptions,
    ) -> Result<Self> {
        let (_cancel, cancelled) = tokio::sync::watch::channel(false);
        Self::connect_cancellable(account, endpoint, options, cancelled).await
    }
    /// Cancellation runs the normal Logical/Physical close before returning.
    pub async fn connect_cancellable(
        account: &Account,
        endpoint: &DeviceEndpoint,
        options: ConnectOptions,
        mut cancelled: tokio::sync::watch::Receiver<bool>,
    ) -> Result<Self> {
        ensure!(!*cancelled.borrow(), "connection cancelled");
        let link = tokio::select! {
            biased;
            _ = wait_cancelled(&mut cancelled) => anyhow::bail!("connection cancelled"),
            result = link::open_lan(endpoint) => result.context("bind local LAN interface")?,
        };
        if *cancelled.borrow() {
            let _ = link.close().await;
            anyhow::bail!("connection cancelled");
        }
        let timeout = options.timeout;
        let (session, waiting) = Self::start_link(account, endpoint, options, Box::new(link))?;
        tokio::select! {
            biased;
            _ = wait_cancelled(&mut cancelled) => {
                let _ = session.close().await;
                anyhow::bail!("connection cancelled");
            }
            result = tokio::time::timeout(timeout, waiting) => match result {
                Ok(Ok(result)) => {
                    result?;
                    if *cancelled.borrow() {
                        let _ = session.close().await;
                        anyhow::bail!("connection cancelled");
                    }
                    if let Err(error) = session.publish_camera_services().await {
                        tracing::warn!(
                            target: "session",
                            "[session] publish camera services failed: {error:#}"
                        );
                    }
                    if *cancelled.borrow() {
                        let _ = session.close().await;
                        anyhow::bail!("connection cancelled");
                    }
                    Ok(session)
                }
                Ok(Err(_)) => anyhow::bail!("connection ended before Networking came online"),
                Err(_) => {
                    let _ = session.close().await;
                    anyhow::bail!("connection timed out: no Networking success response received");
                }
            },
        }
    }

    pub(crate) fn start_link(
        account: &Account,
        endpoint: &DeviceEndpoint,
        options: ConnectOptions,
        link: Box<dyn Link>,
    ) -> Result<(Self, oneshot::Receiver<Result<()>>)> {
        let (commands, receiver) = mpsc::channel(64);
        let (events, _) = broadcast::channel(256);
        let log_id = format!("{:08x}", rand::random::<u32>());
        let lifecycle = crate::session::Lifecycle::new(events.clone(), log_id.clone());
        let kind = link.kind();
        let link_id = link.id();
        tracing::info!(
            target: "session",
            "[session] session={} link={} id={} local={} peer={}",
            log_id,
            kind,
            link_id,
            endpoint.local_ip,
            endpoint.ip
        );
        let region = options.build_region.clone().unwrap_or_default();
        let session = Self {
            inner: Arc::new(SessionInner {
                log_id,
                account: account.clone(),
                endpoint: endpoint.clone(),
                route: Mutex::new((endpoint.local_ip, endpoint.ip)),
                p2p_link: Mutex::new(None),
                lifecycle,
                close: tokio::sync::Mutex::new(()),
                options,
                commands,
                events,
                peer_short: Mutex::new(String::new()),
                peer_lan: Mutex::new(None),
                peer_lan_port: Mutex::new(None),
                peer_services: Mutex::new(BTreeMap::new()),
                region: Mutex::new(region),
                cast: Arc::new(CastPool::default()),
                extensions: Mutex::new(HashMap::new()),
            }),
        };
        session
            .lifecycle()
            .transition(crate::session::SessionState::Linking { kind });
        let (ready, waiting) = oneshot::channel();
        let actor = PhysicalActor::new(session.clone(), link, receiver, ready)?;
        let task_session = session.clone();
        tokio::spawn(async move {
            if let Err(error) = actor.run().await {
                let _ = task_session
                    .inner
                    .events
                    .send(SessionEvent::Disconnected(error.to_string()));
            }
        });
        Ok((session, waiting))
    }

    #[cfg(target_os = "linux")]
    #[allow(dead_code)]
    fn hotspot_endpoint(&self, preferred_local_ip: Option<Ipv4Addr>) -> Option<DeviceEndpoint> {
        if self.state().kind() != Some(super::LinkKind::Ble) {
            return None;
        }
        let port =
            (*crate::common::lock_or_recover(&self.inner.peer_lan_port, "session.peer_lan_port"))?;
        let (local_ip, ip) =
            crate::discovery::find_default_gateway_for_lan(preferred_local_ip).ok()??;
        Some(DeviceEndpoint {
            local_ip,
            ip,
            port,
            ..self.inner.endpoint.clone()
        })
    }

    #[cfg(target_os = "linux")]
    #[allow(dead_code)]
    async fn probe_hotspot(
        account: &Account,
        endpoint: &DeviceEndpoint,
        options: ConnectOptions,
        cancelled: &mut tokio::sync::watch::Receiver<bool>,
    ) -> Option<Self> {
        let DeviceEndpoint {
            local_ip, ip, port, ..
        } = endpoint;
        tracing::info!(
            target: "session",
            "[session] smart BLE -> probing hotspot gateway LAN: local={local_ip} peer={ip}:{port}",
        );
        // Cancel the LAN actor explicitly without shortening subsequent channel timeouts.
        let (stop, rx) = tokio::sync::watch::channel(false);
        let probe = Self::connect_cancellable(account, endpoint, options, rx);
        tokio::pin!(probe);
        tokio::select! {
            biased;
            reason = tokio::time::timeout(Duration::from_secs(2), wait_cancelled(cancelled)) => {
                stop.send_replace(true);
                let _ = probe.await;
                if reason.is_err() {
                    tracing::info!(target: "session",
                        "[session] smart BLE -> hotspot gateway {ip}:{port} timed out; falling back to P2P");
                }
                None
            }
            result = &mut probe => match result {
                Ok(lan) => {
                    tracing::info!(target: "session",
                        "[session] smart BLE -> hotspot gateway LAN connected: local={local_ip} peer={ip}:{port}");
                    Some(lan)
                }
                Err(error) => {
                    tracing::info!(target: "session",
                        "[session] smart BLE -> hotspot gateway {ip}:{port} failed ({error:#}); falling back to P2P");
                    None
                }
            },
        }
    }

    pub fn account(&self) -> &Account {
        &self.inner.account
    }
    /// Lifecycle state is written only by `session::lifecycle`.
    pub fn state(&self) -> crate::session::SessionState {
        self.inner.lifecycle.state()
    }
    pub fn is_closed(&self) -> bool {
        matches!(self.state(), crate::session::SessionState::Closed)
            || self.inner.commands.is_closed()
    }
    /// Stable short id attached to every log line of this session.
    pub fn log_id(&self) -> &str {
        &self.inner.log_id
    }
    /// Active physical medium, derived from the lifecycle single source of truth.
    pub fn link_kind(&self) -> Option<crate::session::LinkKind> {
        self.inner.lifecycle.link_kind()
    }
    pub(crate) fn lifecycle(&self) -> &crate::session::Lifecycle {
        &self.inner.lifecycle
    }
    /// PC and OTHER_PC identities use Windows-compatible SDK channels.
    pub(crate) fn sdk_platform(&self) -> SdkPlatform {
        SdkPlatform::Windows
    }
    pub fn local_ip(&self) -> Ipv4Addr {
        crate::common::lock_or_recover(&self.inner.route, "session.route").0
    }
    pub fn peer_ip(&self) -> Ipv4Addr {
        crate::common::lock_or_recover(&self.inner.route, "session.route").1
    }
    pub fn peer_port(&self) -> Option<u16> {
        (self.inner.endpoint.port != 0).then_some(self.inner.endpoint.port)
    }
    pub(crate) fn primary_peer_ip(&self) -> Ipv4Addr {
        self.inner.endpoint.ip
    }
    pub(crate) fn set_link_route(&self, local: Ipv4Addr, remote: Ipv4Addr) {
        *crate::common::lock_or_recover(&self.inner.route, "session.route") = (local, remote);
    }
    #[allow(dead_code)]
    pub(crate) fn local_ip_for_peer(&self, peer_ip: Ipv4Addr) -> Ipv4Addr {
        let (route_local, route_peer) =
            *crate::common::lock_or_recover(&self.inner.route, "session.route");
        if route_peer == peer_ip && !route_local.is_unspecified() {
            return route_local;
        }
        if self.inner.endpoint.ip == peer_ip && !self.inner.endpoint.local_ip.is_unspecified() {
            return self.inner.endpoint.local_ip;
        }
        Ipv4Addr::UNSPECIFIED
    }
    #[allow(dead_code)]
    pub(crate) fn retain_p2p_link(&self, link: DirectGroup) {
        if let Some(previous) =
            crate::common::lock_or_recover(&self.inner.p2p_link, "session.p2p_link").replace(link)
        {
            tokio::spawn(async move {
                let _ = previous.close().await;
            });
        }
    }
    pub(crate) fn release_p2p_link(&self) {
        if let Some(link) =
            crate::common::lock_or_recover(&self.inner.p2p_link, "session.p2p_link").take()
        {
            tokio::spawn(async move {
                let _ = link.close().await;
            });
        }
    }
    pub fn peer_short_id(&self) -> String {
        crate::common::lock_or_recover(&self.inner.peer_short, "session.peer_short").clone()
    }
    #[allow(dead_code)]
    fn peer_lan_info(&self) -> Option<crate::session::PeerLanInfo> {
        crate::common::lock_or_recover(&self.inner.peer_lan, "session.peer_lan").clone()
    }
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn supports_p2p_gc(&self) -> bool {
        self.inner
            .options
            .wifi_capabilities
            .is_some_and(crate::WifiCapabilities::supports_gc)
    }
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn p2p_device_address(&self) -> Option<&str> {
        self.inner.options.p2p_device_address.as_deref()
    }
    pub(crate) fn peer_service_data(&self, unique_name: &str) -> Option<Vec<u8>> {
        crate::common::lock_or_recover(&self.inner.peer_services, "session.peer_services")
            .get(unique_name)
            .cloned()
    }
    pub fn events(&self) -> broadcast::Receiver<SessionEvent> {
        self.inner.events.subscribe()
    }
    /// Lazily created per-session state owned by a feature module.
    #[allow(dead_code)]
    pub(crate) fn extension<T>(&self) -> Arc<T>
    where
        T: Any + Send + Sync + Default + 'static,
    {
        let mut extensions =
            crate::common::lock_or_recover(&self.inner.extensions, "session.extensions");
        extensions
            .entry(TypeId::of::<T>())
            .or_insert_with(|| Arc::new(T::default()))
            .clone()
            .downcast::<T>()
            .unwrap_or_else(|_| unreachable!("session extension type id mismatch"))
    }
    pub(crate) fn report_phase(&self, phase: impl Into<String>) {
        let _ = self.inner.events.send(SessionEvent::Phase(phase.into()));
    }
    pub(crate) fn report_failure(&self, stage: impl Into<String>, reason: impl Into<String>) {
        let stage = stage.into();
        let reason = reason.into();
        let _ = self.inner.events.send(SessionEvent::Failed {
            stage: stage.clone(),
            reason: reason.clone(),
        });
        tracing::warn!(
            target: "session",
            "[session] failed stage={stage} reason={reason}"
        );
    }
    pub(crate) async fn open_channel(
        &self,
        service: &str,
        trust: u32,
        platform: SdkPlatform,
    ) -> Result<Channel> {
        self.open_channel_with_data(service, trust, platform, "")
            .await
    }
    /// One CAST SDK connection per session, with an independent lease for each
    /// screen owner. Near-field upgrades retain it until the session closes.
    /// Cloning a Channel preserves its existing lease.
    #[allow(dead_code)]
    pub(crate) async fn open_cast(&self) -> Result<Channel> {
        let pool = self.inner.cast.clone();
        let mut current = pool.current.lock().await;
        let active_kind = self.link_kind();
        let shared = match current.as_ref().filter(|shared| {
            !shared.channel.inner.closed.load(Ordering::Acquire)
                && !shared.channel.inner.commands.is_closed()
                && (shared.users.load(Ordering::Acquire) > 0
                    || active_kind.is_none_or(|kind| shared.channel.link_kind() == kind))
        }) {
            Some(shared) => shared.clone(),
            None => {
                if let Some(previous) = current.take() {
                    let _ = previous.channel.close_transport().await;
                }
                let channel = self
                    .open_channel(super::CAST_SERVICE, super::TRUST_PAIR, self.sdk_platform())
                    .await?;
                let shared = Arc::new(CastShared {
                    channel,
                    users: AtomicUsize::new(0),
                });
                *current = Some(shared.clone());
                shared
            }
        };
        shared.users.fetch_add(1, Ordering::AcqRel);
        let initial = shared.channel.subscribe();
        let inner = shared.channel.inner.clone();
        drop(current);
        Ok(Channel {
            inner,
            lease: Some(Arc::new(CastLease {
                shared,
                released: AtomicBool::new(false),
                initial: Mutex::new(Some(initial)),
                runtime: tokio::runtime::Handle::current(),
            })),
        })
    }
    /// Ask the actor to resend the SDK port request for a channel that the
    /// phone confirmed only after our first attempt.
    pub(crate) async fn retry_sdk(&self, full: u32) {
        let _ = self.inner.commands.send(Command::RetrySdk { full }).await;
    }
    pub(crate) async fn open_channel_with_data(
        &self,
        service: &str,
        trust: u32,
        platform: SdkPlatform,
        user_data: &str,
    ) -> Result<Channel> {
        if let Some(kind) = self.link_kind()
            && let Err(error) = crate::session::policy::check(service, kind)
        {
            self.report_failure("policy", format!("{error:#}"));
            return Err(error);
        }
        let (reply, wait) = oneshot::channel();
        self.inner
            .commands
            .send(Command::Open {
                service: service.into(),
                trust,
                platform,
                user_data: user_data.into(),
                reply,
            })
            .await
            .context("connection is closed")?;
        tokio::time::timeout(self.inner.options.timeout, wait)
            .await
            .context("timed out establishing service channel")?
            .context("service channel setup interrupted")?
    }
    /// Wait for one reverse SDK channel. Ready channels are retained until claimed.
    pub(crate) async fn accept_channel(&self, service: &str) -> Result<Channel> {
        ensure!(
            INCOMING.contains(&service),
            "unregistered inbound service {service}"
        );
        let (reply, wait) = oneshot::channel();
        self.inner
            .commands
            .send(Command::Accept {
                service: service.into(),
                reply,
            })
            .await
            .context("connection is closed")?;
        let channel = wait.await.context("inbound channel wait interrupted")??;
        if let Err(error) = crate::session::policy::check(service, channel.link_kind()) {
            self.report_failure("policy", format!("{error:#}"));
            let _ = channel.close().await;
            return Err(error);
        }
        Ok(channel)
    }
    pub(crate) async fn send_networking(&self, module: u8, data: &[u8]) -> Result<()> {
        let (reply, wait) = oneshot::channel();
        self.inner
            .commands
            .send(Command::Networking {
                module,
                data: data.to_vec(),
                reply,
            })
            .await
            .context("connection is closed")?;
        wait.await?
    }
    #[allow(dead_code)]
    pub(crate) async fn begin_link_upgrade(&self, query: &[u8], timeout: Duration) -> Result<u32> {
        let (reply, wait) = oneshot::channel();
        self.inner
            .commands
            .send(Command::BeginLinkUpgrade {
                query: query.to_vec(),
                timeout,
                reply,
            })
            .await?;
        wait.await?
    }
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    pub(crate) async fn cancel_link_upgrade(&self, full: u32) -> Result<()> {
        let (reply, wait) = oneshot::channel();
        self.inner
            .commands
            .send(Command::CancelLinkUpgrade { full, reply })
            .await?;
        wait.await?
    }
    #[allow(dead_code)]
    pub(crate) async fn cancel_active_link_upgrade(&self) -> Result<()> {
        let (reply, wait) = oneshot::channel();
        self.inner
            .commands
            .send(Command::CancelActiveLinkUpgrade { reply })
            .await?;
        wait.await?
    }
    #[cfg_attr(not(any(target_os = "windows", target_os = "linux")), allow(dead_code))]
    pub(crate) async fn upgrade_physical(
        &self,
        params: crate::session::UpgradePhysicalParams,
    ) -> Result<()> {
        params.io.socket.connect(params.io.peer).await?;
        let (reply, wait) = oneshot::channel();
        self.inner
            .commands
            .send(Command::UpgradePhysical { params, reply })
            .await?;
        wait.await?
    }
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) async fn retire_secondary(&self, reason: &str) -> Result<()> {
        let (reply, wait) = oneshot::channel();
        self.inner
            .commands
            .send(Command::RetireSecondary {
                reason: reason.to_owned(),
                reply,
            })
            .await?;
        wait.await?
    }
    /// Add/update an active business service, or withdraw it with None.
    pub(crate) async fn set_service(
        &self,
        app_name: &str,
        service_name: &str,
        data: Option<&[u8]>,
    ) -> Result<()> {
        let (reply, wait) = oneshot::channel();
        self.inner
            .commands
            .send(Command::SetService {
                app: app_name.to_owned(),
                name: service_name.to_owned(),
                data: data.map(<[u8]>::to_vec),
                reply,
            })
            .await
            .context("Networking is closed; cannot update service registration")?;
        wait.await?
    }
    /// Toggle local acceptance of inbound UniversalClipboard channels without
    /// withdrawing `pcmanager:universalClipboard` from Networking discovery.
    pub(crate) async fn set_clipboard_active(&self, active: bool) -> Result<()> {
        let (reply, wait) = oneshot::channel();
        self.inner
            .commands
            .send(Command::SetClipboardActive { active, reply })
            .await
            .context("Networking is closed; cannot update clipboard state")?;
        wait.await
            .context("Networking closed before clipboard state updated")
    }
    /// Publish the PC-side hardware service after Networking is up. Doing it
    /// in the initial NetworkDevice makes the phone open a reverse logical
    /// while the Physical/auth handshake is still in flight.
    pub(crate) async fn publish_camera_services(&self) -> Result<()> {
        self.set_service("com.milink.service", "distributedHardware", Some(&[]))
            .await?;
        self.set_service("com.milink.service", "cameraCommand", Some(&[1, 1, 1, 1]))
            .await?;
        Ok(())
    }
    pub async fn close(&self) -> Result<()> {
        let _closing = self.inner.close.lock().await;
        let (reply, wait) = oneshot::channel();
        let result = match tokio::time::timeout(Duration::from_secs(3), async {
            if self
                .inner
                .commands
                .send(Command::Close(reply))
                .await
                .is_err()
            {
                return Ok(());
            }
            wait.await
                .context("session close acknowledgement interrupted")
                .and_then(|result| result)
        })
        .await
        {
            Ok(result) => result,
            Err(_) => Err(anyhow::anyhow!(
                "timed out waiting for session close acknowledgement"
            )),
        };
        let link = crate::common::lock_or_recover(&self.inner.p2p_link, "session.p2p_link").take();
        let released = if let Some(link) = link {
            link.close().await
        } else {
            Ok(())
        };
        result.and(released)
    }
}
