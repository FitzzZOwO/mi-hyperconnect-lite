//! Commands sent to the physical actor.
use super::super::device::physical_sync;
use super::super::{Command, SdkPlatform};
use super::logical::network_transport;
use super::{PendingPhysical, PhysicalActor, UpgradeState};
use crate::Result;
use crate::protocol::messages::{
    device::{device_service, encode_networking_sync},
    lyra::{LogicalBody, LogicalClose, LogicalFrame},
};
use crate::transport::link::Link;
use anyhow::{Context, ensure};
use std::time::{Duration, Instant};

impl PhysicalActor {
    pub(super) async fn command(&mut self, command: Command) -> Result<()> {
        match command {
            Command::BeginLinkUpgrade {
                query,
                timeout,
                reply,
            } => {
                let _ = reply.send(self.begin_link_upgrade(query, timeout));
            }
            Command::CancelLinkUpgrade { full, reply } => {
                let result = self.cancel_link_upgrade(full).await;
                let _ = reply.send(result);
            }
            Command::CancelActiveLinkUpgrade { reply } => {
                let result = self.cancel_active_link_upgrade().await;
                let _ = reply.send(result);
            }
            Command::UpgradePhysical { params, reply } => {
                let mut reply = Some(reply);
                if let Err(error) = self.start_upgrade_physical(params, &mut reply) {
                    self.phase(&format!("P2P Physical setup failed: {error:#}"));
                    if let Some(reply) = reply {
                        let _ = reply.send(Err(error));
                    }
                }
            }
            Command::RetireSecondary { reason, reply } => {
                let has_other_service = self.connections.values().any(|c| {
                    c.physical == 1
                        && c.service != crate::session::NETWORKING
                        && c.channel.as_ref().is_none_or(|ch| {
                            !ch.inner.closed.load(std::sync::atomic::Ordering::Acquire)
                        })
                });
                let result = if self.upgrade.is_some() || has_other_service {
                    tracing::debug!(
                        target: "session",
                        "[session] session={} skipping retire_secondary ({reason}): upgrade_pending={} other_services={has_other_service}",
                        self.session.log_id(),
                        self.upgrade.is_some()
                    );
                    Ok(())
                } else if self.secondary.is_some() || self.secondary_ready {
                    self.retire_secondary(&reason).await
                } else {
                    Ok(())
                };
                let _ = reply.send(result);
            }
            Command::Open {
                service,
                trust,
                platform,
                user_data,
                reply,
            } => self.open_logical(service, trust, platform, user_data, reply),
            Command::Accept { service, reply } => self.accept_channel(service, reply),
            Command::Networking {
                module,
                data,
                reply,
            } => {
                let _ = reply.send(self.send_networking(module, &data));
            }
            Command::SetService {
                app,
                name,
                data,
                reply,
            } => {
                let _ = reply.send(self.update_service(&app, &name, data.as_deref()));
            }
            Command::SetClipboardActive { active, reply } => {
                self.set_clipboard_active(active);
                let _ = reply.send(());
            }
            Command::CloseChannel(id, force, reply) => {
                let result = self.close_channel(id, force).await;
                let _ = reply.send(result);
            }
            Command::RetrySdk { full } => {
                let Some(connection) = self.connections.remove(&full) else {
                    return Ok(());
                };
                let retry = connection.channel.is_none()
                    && !connection.closing
                    && connection.service != crate::session::NETWORKING;
                tracing::info!(
                    target: "session",
                    "[session] RetrySdk full={} service={} retry={}",
                    full,
                    connection.service,
                    retry
                );
                let result = if retry {
                    self.start_sdk(&connection)
                } else {
                    Ok(())
                };
                self.connections.insert(full, connection);
                result?;
            }
            Command::Close(reply) => self.begin_close(reply).await?,
        }
        Ok(())
    }

    pub(super) fn begin_link_upgrade(&mut self, query: Vec<u8>, timeout: Duration) -> Result<u32> {
        ensure!(
            self.transport.is_active() && !self.secondary_ready,
            "link upgrade requires an authenticated active session without an attached secondary link"
        );
        ensure!(
            !self
                .connections
                .values()
                .any(|connection| connection.upgrade.is_client()),
            "link upgrade is already in progress"
        );
        ensure!(
            self.network_full != 0,
            "Networking is not ready to start link upgrade"
        );
        let primary = self
            .connections
            .get(&self.network_full)
            .context("Networking Logical is closed")?;
        ensure!(
            primary.phase == 3 && primary.auth.complete(),
            "Networking Logical has not completed service response"
        );
        // Already-connected logical channels reject non-Disconnect frames (error 15014).
        // Medium upgrade opens a fresh logical channel carrying a `ServiceRequest`, target
        // medium, and `ServerQuery` upgrade payload, leaving `self.network_full` untouched.
        let full = self.start_logical(
            crate::session::NETWORKING,
            crate::session::TRUST_PAIR,
            self.session.sdk_platform(),
            "",
            timeout,
            None,
        )?;
        tracing::debug!(
            target: "session",
            "[session] session={} link upgrade logical full={} query bytes={}",
            self.session.log_id(),
            full,
            query.len(),
        );
        if let Some(c) = self.connections.get_mut(&full) {
            c.upgrade = UpgradeState::Client {
                query,
                deadline: Instant::now() + super::UPGRADE_CLIENT_DEADLINE,
            };
        }
        self.phase(&format!(
            "opened Logical for link upgrade query full={full} carrier={} timeout_ms={}",
            self.transport.kind(),
            timeout.as_millis()
        ));
        Ok(full)
    }

    async fn cancel_link_upgrade(&mut self, full: u32) -> Result<()> {
        let primary_networking = full == self.network_full;
        // Call `fail_upgrade` first while the connection is still present so
        // `keep_inbound_lan` can preserve an active inbound LAN carrier.
        self.fail_upgrade(full, "link upgrade cancelled".into());
        if primary_networking {
            if let Some(connection) = self.connections.get_mut(&full) {
                connection.upgrade = UpgradeState::None;
            }
            return Ok(());
        }
        let keep_inbound_lan = self
            .connections
            .get(&full)
            .is_some_and(|c| !c.outgoing && c.physical == 0 && self.transport.is_active());
        if keep_inbound_lan {
            if let Some(connection) = self.connections.get_mut(&full) {
                connection.upgrade = UpgradeState::None;
            }
            self.fallback_quick_peer_port_to_lan(full).await;
            return Ok(());
        }
        if let Some(mut connection) = self.connections.remove(&full) {
            if let Some(channel) = connection.channel.take() {
                channel.notify_closed("link upgrade cancelled".into());
            }
            connection.channel_generation = None;
            connection.channel_ready = false;
            connection.sdk_port = None;
            if self.physical_active(connection.physical) {
                return self.queue_on(
                    connection.physical,
                    &close_frame(connection.local, connection.remote, full),
                );
            }
        }
        Ok(())
    }

    async fn cancel_active_link_upgrade(&mut self) -> Result<()> {
        let mut targets: Vec<u32> = self
            .connections
            .iter()
            .filter_map(|(&full, connection)| connection.upgrade.is_client().then_some(full))
            .collect();
        if let Some(full) = self.upgrade.as_ref().map(|upgrade| upgrade.full)
            && !targets.contains(&full)
        {
            targets.push(full);
        }
        let mut last_error = None;
        for full in targets {
            if let Err(error) = self.cancel_link_upgrade(full).await {
                last_error = Some(error);
            }
        }
        match last_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    fn start_upgrade_physical(
        &mut self,
        params: crate::session::UpgradePhysicalParams,
        reply: &mut Option<tokio::sync::oneshot::Sender<Result<()>>>,
    ) -> Result<()> {
        let crate::session::UpgradePhysicalParams {
            io,
            medium,
            full,
            introduction,
            tunnel_port,
            local,
            peer,
            timeout,
        } = params;
        let connection = self
            .connections
            .get(&full)
            .context("upgrade Logical not found")?;
        ensure!(
            connection.upgrade.is_client() && connection.phase == 3,
            "upgrade Logical has not received service response"
        );
        ensure!(
            self.secondary.is_none(),
            "secondary Physical already exists"
        );
        let kind = if medium == crate::session::MEDIUM_P2P {
            crate::session::LinkKind::Direct
        } else {
            crate::session::LinkKind::Lan
        };
        let secondary: Box<dyn Link> = Box::new(crate::transport::lan::LanLink::with_medium(
            io, kind, medium,
        )?);
        secondary.queue(
            &physical_sync(
                self.session.account(),
                &self.session.inner.options.device_name,
                self.session.account().device_type,
                medium,
                self.session.inner.options.wifi_capabilities.as_ref(),
            )
            .try_encode()?,
        )?;
        let reply = reply.take().context("missing upgrade reply channel")?;
        self.session
            .lifecycle()
            .transition(crate::session::SessionState::Migrating {
                from: self.transport.kind(),
                to: kind,
            });
        self.secondary = Some(secondary);
        self.upgrade = Some(PendingPhysical {
            full,
            introduction,
            tunnel_port,
            local,
            peer,
            previous_route: (self.session.local_ip(), self.session.peer_ip()),
            deadline: Instant::now() + timeout,
            introduced: false,
            reply,
        });
        Ok(())
    }

    fn open_logical(
        &mut self,
        service: String,
        trust: u32,
        platform: SdkPlatform,
        user_data: String,
        reply: tokio::sync::oneshot::Sender<Result<crate::session::Channel>>,
    ) {
        if self.session.peer_ip().is_unspecified() || self.session.local_ip().is_unspecified() {
            let _ = reply.send(Err(anyhow::anyhow!(
                "BLE same-account connection established; negotiate and connect Wi-Fi Direct before opening services"
            )));
            return;
        }
        if service == crate::session::CAST_SERVICE
            && let Some(queue) = self.accepted.get_mut(&service)
        {
            while let Some(channel) = queue.pop_front() {
                if !channel.is_closed() {
                    let _ = reply.send(Ok(channel));
                    return;
                }
            }
        }
        if let Err(error) = self.start_logical(
            &service,
            trust,
            platform,
            &user_data,
            Duration::from_secs(10),
            Some(reply),
        ) {
            self.phase(&format!("failed to create service channel: {error}"));
        }
    }

    fn accept_channel(
        &mut self,
        service: String,
        reply: tokio::sync::oneshot::Sender<Result<crate::session::Channel>>,
    ) {
        let mut live = None;
        if let Some(queue) = self.accepted.get_mut(&service) {
            while let Some(channel) = queue.pop_front() {
                if !channel.is_closed() {
                    live = Some(channel);
                    break;
                }
            }
        }
        if let Some(channel) = live {
            if let Err(Ok(channel)) = reply.send(Ok(channel)) {
                self.accepted
                    .entry(service)
                    .or_default()
                    .push_front(channel);
            }
        } else {
            self.waiters.entry(service).or_default().push_back(reply);
        }
    }

    fn send_networking(&mut self, module: u8, data: &[u8]) -> Result<()> {
        let connection = self
            .connections
            .get(&self.network_full)
            .context("Networking is closed")?;
        let physical = connection.physical;
        let packet = network_transport(connection, module, data)?;
        self.queue_on(physical, &packet)
    }

    fn update_service(&mut self, app: &str, name: &str, data: Option<&[u8]>) -> Result<()> {
        let mut device = self.own_device.clone();
        device
            .services
            .retain(|service| !(service.name() == name && service.app() == app));
        if let Some(data) = data {
            device
                .services
                .push(device_service(app, name, data.to_vec()));
        }
        self.replace_own_device(device);
        let connection = self
            .connections
            .get(&self.network_full)
            .context("Networking is closed")?;
        let sync = encode_networking_sync(1, &self.own_device);
        let physical = connection.physical;
        let packet = network_transport(connection, 0, &sync)?;
        self.queue_on(physical, &packet)?;
        self.phase(&format!(
            "Networking: {} service {app}:{name} state_version={}",
            if data.is_some() {
                "published"
            } else {
                "withdrew"
            },
            self.service_version
        ));
        Ok(())
    }

    fn set_clipboard_active(&mut self, active: bool) {
        self.clipboard_active = active;
        if !active {
            for channel in self
                .accepted
                .remove(crate::protocol::service::CLIPBOARD_LOCAL)
                .unwrap_or_default()
            {
                channel.notify_closed("clipboard paused".into());
                self.force_close_channel_by_id(channel.id(), "clipboard paused");
            }
        }
        self.phase(&format!(
            "Networking: clipboard inbound channels {}",
            if active { "enabled" } else { "paused" }
        ));
    }

    async fn close_channel(&mut self, id: u32, force: bool) -> Result<()> {
        let Some(full) = self
            .connections
            .iter()
            .find_map(|(full, c)| (c.sdk_id == id).then_some(*full))
        else {
            return Ok(());
        };
        let (physical, packet) = {
            let Some(connection) = self.connections.get_mut(&full) else {
                return Ok(());
            };
            if !force && !connection.closing {
                connection.closing = true;
                if let Some(channel) = &connection.channel {
                    channel.notify_closed("channel closing".into());
                }
                (
                    connection.physical,
                    close_frame(connection.local, connection.remote, connection.full),
                )
            } else {
                let Some(mut connection) = self.connections.remove(&full) else {
                    return Ok(());
                };
                if let Some(channel) = connection.channel.take() {
                    channel.notify_closed("channel closed".into());
                }
                connection.channel_generation = None;
                connection.channel_ready = false;
                connection.sdk_port = None;
                (
                    connection.physical,
                    close_frame(connection.local, connection.remote, connection.full),
                )
            }
        };
        self.queue_on(physical, &packet)?;
        Ok(())
    }

    async fn begin_close(&mut self, reply: tokio::sync::oneshot::Sender<Result<()>>) -> Result<()> {
        let mut closing = Vec::new();
        for connection in self.connections.values() {
            if connection.remote != 0 && self.physical_active(connection.physical) {
                closing.push((
                    connection.physical,
                    close_frame(connection.local, connection.remote, connection.full),
                ));
            }
            if let Some(channel) = &connection.channel {
                channel.notify_closed("local close requested".into());
            }
        }
        for (physical, packet) in closing {
            if let Err(err) = self.queue_on(physical, &packet) {
                tracing::debug!(
                    target: "session",
                    "[session] session={} failed to queue Logical close on physical={physical}: {err:#}",
                    self.session.log_id()
                );
            }
        }
        self.session
            .lifecycle()
            .transition(crate::session::SessionState::Closing {
                reason: "local close requested".into(),
            });
        self.closing = Some((Instant::now() + Duration::from_millis(200), reply, false));
        Ok(())
    }
}

fn close_frame(local: u8, remote: u8, full: u32) -> Vec<u8> {
    LogicalFrame {
        local,
        remote,
        full,
        encrypted: false,
        body: LogicalBody::Close(LogicalClose {
            reason: Some(15001),
        }),
    }
    .encode()
}
