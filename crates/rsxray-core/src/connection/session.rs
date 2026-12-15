use super::*;
pub(super) struct Session {
    pub(super) dir: PathBuf,
    pub(super) state: ConnectionState,
    pub(super) xray: CoreManager,
    pub(super) tun: TunManager,
    #[cfg(target_os = "macos")]
    probe: tokio::task::JoinSet<()>,
}

impl Session {
    pub(super) fn new(dir: &Path) -> Self {
        Self {
            dir: dir.to_owned(),
            state: ConnectionState::Disconnected,
            xray: CoreManager::new(dir),
            tun: TunManager::new(dir),
            #[cfg(target_os = "macos")]
            probe: tokio::task::JoinSet::new(),
        }
    }

    pub(super) fn is_preserved(&mut self) -> bool {
        self.state.active().is_some()
            && self.xray.is_running()
            && (!matches!(self.state.owner(), Owner::LocalTun(_)) || self.tun.is_running())
    }

    pub(super) async fn stop(&mut self) -> Result<()> {
        self.stop_with_service(send_request).await
    }

    pub(super) async fn stop_with_service(
        &mut self,
        mut send: impl AsyncFnMut(ServiceRequest) -> Result<ServiceResponse>,
    ) -> Result<()> {
        let owner = self.state.owner();
        self.state = ConnectionState::Disconnecting(owner);
        let result = self.release(owner, &mut send).await;
        self.state = match &result {
            Ok(()) => ConnectionState::Disconnected,
            // macOS can recover its proxy snapshot from disk on the next launch.
            #[cfg(target_os = "macos")]
            Err(_) if owner == Owner::Proxy => ConnectionState::Disconnected,
            Err(_) => ConnectionState::CleanupPending(owner),
        };
        result
    }

    async fn release(
        &mut self,
        owner: Owner,
        send: &mut impl AsyncFnMut(ServiceRequest) -> Result<ServiceResponse>,
    ) -> Result<()> {
        #[cfg(target_os = "macos")]
        if matches!(owner, Owner::Proxy | Owner::PacketTunnel) {
            let dir = self.dir.clone();
            let result = tokio::task::spawn_blocking(move || {
                if owner == Owner::Proxy {
                    sysproxy::restore(&dir)
                } else {
                    crate::macos::stop_tunnel()
                }
            })
            .await;
            self.probe.shutdown().await;
            self.xray.stop().await;
            return result?;
        }
        self.xray.stop().await;
        if let Some(mut backend) = TunBackend::new(owner, &mut self.tun, send) {
            backend.stop().await?;
        } else if owner == Owner::Proxy {
            sysproxy::restore(&self.dir)?;
        }
        Ok(())
    }

    pub(super) async fn start(
        &mut self,
        request: Start,
        logs: UnboundedSender<String>,
    ) -> Result<()> {
        self.start_with_service(request, logs, send_request).await
    }

    pub(super) async fn start_with_service(
        &mut self,
        request: Start,
        logs: UnboundedSender<String>,
        mut send_service: impl AsyncFnMut(ServiceRequest) -> Result<ServiceResponse>,
    ) -> Result<()> {
        let (mut candidate, settings) = self.prepare(request, &logs).await?;
        if self
            .state
            .active()
            .is_some_and(|prev| prev.can_reuse(&candidate))
        {
            let transaction = SwitchTransaction::begin(self);
            match transaction
                .execute(self, candidate, &logs, &mut send_service)
                .await?
            {
                None => return Ok(()),
                Some(restart) => candidate = restart,
            }
        }
        self.stop_with_service(&mut send_service).await?;
        self.state = ConnectionState::Connecting(Owner::LocalOnly);
        match self
            .connect_fresh(candidate, settings, logs, &mut send_service)
            .await
        {
            Ok(active) => {
                self.state = ConnectionState::Connected(active);
                Ok(())
            }
            Err(e) => {
                self.state = ConnectionState::CleanupPending(self.state.owner());
                Err(e)
            }
        }
    }

    async fn prepare(
        &mut self,
        request: Start,
        logs: &UnboundedSender<String>,
    ) -> Result<(Box<ActiveSession>, AppSettings)> {
        let Start {
            node,
            settings,
            version,
            use_service,
            routes,
        } = request;
        crate::platform::check_mode(settings.connection_mode)?;
        let next = Owner::for_start(&settings, use_service);
        let core = self
            .xray
            .list_installed_versions()?
            .into_iter()
            .find(|item| item.version == version)
            .context("Requested core is no longer installed")?;
        let binary_path = PathBuf::from(&core.binary_path);
        let mut next_routes = self.state.active().and_then(|a| a.routes.clone());
        resolve_routes(&settings, routes, &mut next_routes)?;
        let rules = next_routes.as_ref().map(|s| s.rules());
        let mut config = generate_xray_config_with_lists(&node, &settings, rules);
        #[cfg(target_os = "macos")]
        if self.state.owner() == Owner::PacketTunnel {
            // Resolve the new upstream on the physical network.
            self.stop().await?;
        }
        let ips = tun::resolve_ipv4(&node.server).await;
        let need_net_info = settings.connection_mode == ConnectionMode::Tun
            || settings.routing_mode == RoutingMode::AllowDomains;
        let net_info = if need_net_info {
            tun::detect_default_network_info().await
        } else {
            tun::DefaultNetworkInfo::default()
        };
        if settings.connection_mode == ConnectionMode::Tun {
            if ips.is_empty() {
                bail!("No IPv4 addresses resolved for VPN server");
            }
            if let Some(iface) = &net_info.interface_name {
                if let Some(outbounds) = config["outbounds"].as_array_mut() {
                    for ob in outbounds.iter_mut().filter(|ob| ob["tag"] == "direct") {
                        ob["streamSettings"] = serde_json::json!({"sockopt":{"interface":iface}});
                    }
                }
                let _ = logs.send(format!("[TUN] Direct outbound bound to interface: {iface}"));
            }
        }
        if let Some(ip) = ips.first() {
            let proxy = &mut config["outbounds"][0]["settings"];
            for key in ["vnext", "servers"] {
                if let Some(server) = proxy.get_mut(key).and_then(|v| v.get_mut(0)) {
                    server["address"] = serde_json::json!(ip);
                }
            }
        }
        if settings.routing_mode == RoutingMode::AllowDomains
            && let Some(router_dns) = &net_info.dns_server
        {
            let proxy_domains = rules.map(|r| r.domains.as_slice()).unwrap_or(&[]);
            configure_allow_domains_split_dns(
                &mut config,
                &node.server,
                ips.first().map(String::as_str),
                proxy_domains,
                router_dns,
            );
            let _ = logs.send(format!(
                "[DNS] Split DNS: direct -> {router_dns}, proxy lists -> {}",
                if router_dns == "1.1.1.1" {
                    "8.8.8.8"
                } else {
                    "1.1.1.1"
                }
            ));
        } else if let Some(ip) = ips.first() {
            config["dns"] =
                serde_json::json!({"hosts":{(node.server):ip},"servers":["1.1.1.1","8.8.8.8"]});
        }

        let candidate = ActiveSession {
            binary_path,
            config,
            socks_port: settings.socks_port,
            http_port: settings.http_port,
            server_port: node.port,
            ips,
            owner: next,
            routes: next_routes,
        };
        Ok((Box::new(candidate), settings))
    }

    async fn connect_fresh(
        &mut self,
        candidate: Box<ActiveSession>,
        settings: AppSettings,
        logs: UnboundedSender<String>,
        send: &mut impl AsyncFnMut(ServiceRequest) -> Result<ServiceResponse>,
    ) -> Result<Box<ActiveSession>> {
        #[cfg(target_os = "macos")]
        let mut candidate = candidate;
        let next = candidate.owner;
        #[cfg(target_os = "macos")]
        let bridge = if next == Owner::PacketTunnel {
            let interface = tokio::task::spawn_blocking(crate::macos::interface).await??;
            let probe = bind_probe(&mut candidate.config).await?;
            Some((
                prepare_tunnel(&mut candidate.config, interface, &settings)?,
                probe,
            ))
        } else {
            None
        };

        candidate.launch(&mut self.xray, logs.clone()).await?;
        if cfg!(windows) && settings.connection_mode == ConnectionMode::Tun {
            tokio::select! {
                error=self.xray.wait_for_exit()=>return Err(error),
                result=self.tun.ensure_installed(Some(settings.http_port),&logs)=>result?,
            }
        }
        #[cfg(target_os = "macos")]
        if next == Owner::Proxy {
            let dir = self.dir.clone();
            let port = settings.http_port;
            tokio::task::spawn_blocking(move || sysproxy::enable(&dir, port)).await??;
        }
        self.state = ConnectionState::Connecting(next);
        match next {
            Owner::LocalOnly => {}
            #[cfg(target_os = "macos")]
            Owner::Proxy => {}
            #[cfg(not(target_os = "macos"))]
            Owner::Proxy => sysproxy::enable(&self.dir, settings.http_port)?,
            #[cfg(target_os = "macos")]
            Owner::PacketTunnel => {
                let ((port, interface, secret), probe) = bridge.context("Missing packet bridge")?;
                let probe_port = probe.local_addr()?.port();
                self.probe.spawn(serve_probe(probe));
                verify_bridge(port, &secret).await?;
                let endpoint = candidate.ips[0].clone();
                tokio::task::spawn_blocking(move || {
                    crate::macos::start_tunnel(port, &endpoint, &interface, &secret, probe_port)
                })
                .await??;
            }

            Owner::LocalTun(_) | Owner::ServiceTun(_) => {
                let mut backend = TunBackend::new(next, &mut self.tun, send).expect("TUN owner");
                backend.start(&self.dir, &candidate.ips, &logs).await?;
            }
            Owner::Idle => unreachable!(),
        }
        anyhow::ensure!(
            self.xray.is_running(),
            "Xray exited while configuring the network"
        );
        Ok(candidate)
    }
}
