use super::*;

#[tokio::test]
async fn recovery_cannot_remove_an_active_config() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = dir.path().join("runtime");
    std::fs::create_dir(&runtime).unwrap();
    let config = runtime.join("active_config.json");
    std::fs::write(&config, "{}").unwrap();
    let lock = session_lock(dir.path()).unwrap();
    assert!(ConnectionManager::recover(dir.path()).is_err());
    assert!(config.exists());
    drop(lock);
    ConnectionManager::recover(dir.path()).unwrap();
    assert!(!config.exists());
}

#[cfg(not(any(windows, all(target_os = "macos", feature = "macos-tun"))))]
#[tokio::test]
async fn unsupported_modes_leave_the_existing_session_alone() {
    let dir = tempfile::tempdir().unwrap();
    let mut session = Session::new(dir.path());
    session.state = ConnectionState::Connecting(Owner::LocalOnly);
    for mode in [ConnectionMode::Tun, ConnectionMode::SystemProxy] {
        if crate::platform::MODES.contains(&mode) {
            continue;
        }
        let request = Start {
            settings: AppSettings {
                connection_mode: mode,
                ..Default::default()
            },
            node: crate::parser::parse_single_uri("trojan://test@localhost:443").unwrap(),
            version: "absent".into(),
            use_service: true,
            routes: None,
        };
        let (tx, _) = mpsc::unbounded_channel();
        let err = session.start(request, tx).await.unwrap_err();
        assert!(err.to_string().contains("Unsupported connection mode"));
        assert_eq!(session.state.owner(), Owner::LocalOnly);
        assert_eq!(dir.path().read_dir().unwrap().count(), 0);
    }
    #[cfg(not(target_os = "macos"))]
    assert!(sysproxy::enable(dir.path(), 8080).is_err());
}

#[tokio::test]
async fn worker_requires_a_complete_matching_routing_revision() {
    use crate::routing_lists::RoutingManager;
    let mut settings = AppSettings {
        routing_mode: RoutingMode::AllowDomains,
        allow_domains_lists: Vec::new(),
        custom_allow_domains: vec!["custom.example".into()],
        ..Default::default()
    };
    let mut manager =
        RoutingManager::new(&std::env::temp_dir().join(uuid::Uuid::new_v4().to_string()));
    let snapshot = manager.begin(&settings, false).run().await.unwrap();
    let id = snapshot.id();
    let mut cache = None;
    assert!(resolve_routes(&settings, None, &mut cache).is_err());
    assert!(resolve_routes(&settings, Some(Routes::Reuse(id)), &mut cache).is_err());
    let wire = serde_json::to_vec(&Routes::Install(snapshot)).unwrap();
    resolve_routes(
        &settings,
        Some(serde_json::from_slice(&wire).unwrap()),
        &mut cache,
    )
    .unwrap();
    let first = cache.clone().unwrap();
    assert_eq!(first.rules().domains, ["domain:custom.example"]);
    resolve_routes(&settings, Some(Routes::Reuse(id)), &mut cache).unwrap();
    assert!(Arc::ptr_eq(&first, cache.as_ref().unwrap()));
    settings
        .allow_domains_lists
        .push("Services/discord.lst".into());
    assert!(resolve_routes(&settings, Some(Routes::Reuse(id)), &mut cache).is_err());
    assert!(Arc::ptr_eq(&first, cache.as_ref().unwrap()));
}

#[tokio::test]
async fn packet_check_is_local_and_does_not_depend_on_selected_routing() {
    let mut config =
        serde_json::json!({"outbounds":[],"routing":{"rules":[{"outboundTag":"direct"}]}});
    let socket = bind_probe(&mut config).await.unwrap();
    let addr = socket.local_addr().unwrap();
    assert!(addr.ip().is_loopback());
    let rule = &config["routing"]["rules"][0];
    assert_eq!(rule["inboundTag"][0], "packet-in");
    assert_eq!(rule["port"], addr.port().to_string());
    assert_eq!(rule["ip"][0], "192.0.2.1/32");
    assert_eq!(
        config["outbounds"][0]["settings"]["redirect"],
        addr.to_string()
    );
    let task = tokio::spawn(serve_probe(socket));
    let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.connect(addr).await.unwrap();
    let nonce = uuid::Uuid::new_v4();
    client.send(b"invalid").await.unwrap();
    client.send(nonce.as_bytes()).await.unwrap();
    let mut reply = [0; 16];
    let n = tokio::time::timeout(std::time::Duration::from_secs(2), client.recv(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(n, 16);
    assert_eq!(&reply, nonce.as_bytes());
    task.abort();
}

#[tokio::test]
async fn bridge_requires_a_matching_auth_response() {
    use tokio::io::AsyncReadExt;
    for status in [0, 1] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let peer = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut greeting = [0; 3];
            sock.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 2]);
            sock.write_all(&[5, 2]).await.unwrap();
            let mut login = [0; 13];
            sock.read_exact(&mut login).await.unwrap();
            assert_eq!(&login, b"\x01\x06rsxray\x04test");
            sock.write_all(&[1, status]).await.unwrap();
        });
        assert_eq!(verify_bridge(port, "test").await.is_ok(), status == 0);
        peer.await.unwrap();
    }
}

#[test]
fn bridge_has_separate_credentials_and_binds_egress() {
    let settings = AppSettings::default();
    let node = crate::parser::parse_single_uri("trojan://test@localhost:443").unwrap();
    let mut config = crate::xray::config::generate_xray_config(&node, &settings);
    let (port, _, secret) = prepare_tunnel(&mut config, "en0".into(), &settings).unwrap();
    let bridge = &config["inbounds"][3];
    assert_eq!(bridge["port"], port);
    assert_eq!(bridge["settings"]["accounts"][0]["pass"], secret);
    assert_eq!(config["inbounds"][1]["settings"]["auth"], "noauth");
    for i in 0..2 {
        assert_eq!(
            config["outbounds"][i]["streamSettings"]["sockopt"]["interface"],
            "en0"
        );
    }
    assert_eq!(config["routing"]["rules"][0]["port"], "53");
}

#[cfg(not(target_os = "macos"))]
#[test]
fn service_availability_does_not_claim_other_modes() {
    let mut settings = AppSettings::default();
    settings.connection_mode = ConnectionMode::SystemProxy;
    assert_eq!(Owner::for_start(&settings, true), Owner::Proxy);
    settings.connection_mode = ConnectionMode::LocalOnly;
    assert_eq!(Owner::for_start(&settings, true), Owner::LocalOnly);
    settings.connection_mode = ConnectionMode::Tun;
    assert_eq!(
        Owner::for_start(&settings, true),
        Owner::ServiceTun(settings.socks_port)
    );
    assert_eq!(
        Owner::for_start(&settings, false),
        Owner::LocalTun(settings.socks_port)
    );
}

#[cfg(windows)]
#[tokio::test]
async fn running_service_updates_routes_without_restarting() {
    let mut requests = Vec::new();
    let mut send = async |req| {
        requests.push(req);
        Ok(ServiceResponse {
            ok: true,
            tun_running: true,
            message: String::new(),
            logs: vec![],
        })
    };
    let (tx, _) = mpsc::unbounded_channel();
    TunBackend::Service(&mut send, 10808)
        .update_routes(&["192.0.2.5".into()], &tx)
        .await
        .unwrap()
        .require_applied()
        .unwrap();
    assert!(
        matches!(requests.as_slice(), [ServiceRequest::UpdateBypassRoutes {
            socks_port: 10808, bypass_ips
        }] if bypass_ips == &[std::net::Ipv4Addr::new(192, 0, 2, 5)])
    );
}

#[cfg(windows)]
#[tokio::test]
async fn legacy_service_rejects_update_then_starts_normally() {
    let (_dir, mut s, b, tx) = regression::setup_review(false).await;
    let mut requests = Vec::new();
    s.start_with_service(b, tx, async |req| {
        let ok = !matches!(req, ServiceRequest::UpdateBypassRoutes { .. });
        let running = matches!(req, ServiceRequest::StartTun { .. });
        requests.push(req);
        Ok(ServiceResponse {
            ok,
            tun_running: running,
            message: String::new(),
            logs: vec![],
        })
    })
    .await
    .unwrap();
    assert!(
        matches!(requests.as_slice(),[ServiceRequest::UpdateBypassRoutes{..},ServiceRequest::StopTun,ServiceRequest::StartTun{bypass_ips,..}] if bypass_ips==&["192.0.2.2"])
    );
}
#[cfg(not(target_os = "macos"))]
#[test]
fn different_socks_port_requires_a_new_adapter() {
    let mut settings = AppSettings {
        connection_mode: ConnectionMode::Tun,
        ..Default::default()
    };
    let original = Owner::for_start(&settings, true);
    settings.socks_port += 1;
    assert_ne!(original, Owner::for_start(&settings, true));
}

#[cfg(windows)]
#[tokio::test]
async fn failed_proxy_cleanup_preserves_snapshot_and_allows_retry() {
    let dir = std::env::temp_dir().join(format!("rsxray-test-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join("proxy-restore.json");
    std::fs::write(&file, b"broken").unwrap();
    let mut session = Session::new(&dir);
    session.state = ConnectionState::Connecting(Owner::Proxy);
    assert!(session.stop().await.is_err());
    assert_eq!(session.state.owner(), Owner::Proxy);
    assert_eq!(std::fs::read(&file).unwrap(), b"broken");
    std::fs::remove_file(file).unwrap();
    session.stop().await.unwrap();
    assert_eq!(session.state.owner(), Owner::Idle);
    std::fs::remove_dir(dir).unwrap();
}

#[tokio::test]
async fn idle_disconnect_is_repeatable() {
    let mut mgr = ConnectionManager::default();
    mgr.disconnect().await.unwrap();
    mgr.disconnect().await.unwrap();
}

#[tokio::test]
async fn child_exit_releases_session_while_ui_pipe_is_still_open() {
    let mut session = Session::new(Path::new("."));
    session.xray = CoreManager::with_short_lived_child();
    session.state = ConnectionState::Connecting(Owner::LocalOnly);
    let (tx, _) = mpsc::unbounded_channel();
    let (_ui, input) = tokio::io::duplex(64);
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        serve(&mut session, BufReader::new(input), io::sink(), tx),
    )
    .await
    .expect("worker waited for a UI command after child exit");
    assert!(result.unwrap_err().to_string().contains("Xray exited"));
    assert_eq!(session.state.owner(), Owner::Idle);
    assert!(!session.xray.is_running());
}

#[tokio::test]
async fn eof_or_broken_input_stops_an_active_session() {
    for input in ["", "{broken"] {
        let mut session = Session::new(Path::new("."));
        session.state = ConnectionState::Connecting(Owner::LocalOnly);
        let (tx, _) = mpsc::unbounded_channel();
        let result = serve(&mut session, input.as_bytes(), io::sink(), tx).await;
        assert_eq!(result.is_ok(), input.is_empty());
        assert_eq!(session.state.owner(), Owner::Idle);
    }
}

#[tokio::test]
async fn explicit_stop_then_eof_is_idempotent() {
    let mut session = Session::new(Path::new("."));
    session.state = ConnectionState::Connecting(Owner::LocalOnly);
    let (tx, _) = mpsc::unbounded_channel();
    let mut replies = Vec::new();
    serve(&mut session, &b"null\nnull\n"[..], &mut replies, tx)
        .await
        .unwrap();
    let replies = String::from_utf8(replies).unwrap();
    assert_eq!(replies.lines().count(), 2);
    for reply in replies.lines() {
        assert!(
            serde_json::from_str::<Result<(), String>>(reply)
                .unwrap()
                .is_ok()
        );
    }
    assert_eq!(session.state.owner(), Owner::Idle);
}

#[test]
fn merge_ips_keeps_previous_and_adds_new_without_duplicates() {
    let old = vec!["192.0.2.1".to_string(), "192.0.2.2".to_string()];
    let new = vec!["192.0.2.2".to_string(), "192.0.2.3".to_string()];
    assert_eq!(
        merge_ips(&old, &new),
        vec!["192.0.2.1", "192.0.2.2", "192.0.2.3"]
    );
}

#[tokio::test]
async fn failed_switch_keeps_existing_session_preserved() {
    let dir = tempfile::tempdir().unwrap();
    let mut session = Session::new(dir.path());
    session.state = ConnectionState::Connecting(Owner::LocalOnly);
    let request = Start {
        settings: AppSettings {
            connection_mode: ConnectionMode::LocalOnly,
            ..Default::default()
        },
        node: crate::parser::parse_single_uri("trojan://test@192.0.2.9:443").unwrap(),
        version: "missing-core".into(),
        use_service: false,
        routes: None,
    };
    let (tx, _) = mpsc::unbounded_channel();
    let err = session.start(request, tx).await.unwrap_err();
    assert!(
        err.to_string()
            .contains("Requested core is no longer installed")
    );
    assert_eq!(session.state.owner(), Owner::LocalOnly);
}

#[cfg(windows)]
mod regression;
#[cfg(windows)]
mod switching;
use super::switch::merge_ips;
use super::worker::serve;
#[cfg(windows)]
fn setup_fake_session_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let xray_dir = dir.path().join("cores").join("xray").join("v1");
    std::fs::create_dir_all(&xray_dir).unwrap();
    let xray_bin = if cfg!(windows) { "xray.exe" } else { "xray" };
    for file in [xray_bin, "geoip.dat", "geosite.dat"] {
        std::fs::write(xray_dir.join(file), b"dummy").unwrap();
    }
    let tun_dir = dir.path().join("cores").join("tun");
    std::fs::create_dir_all(&tun_dir).unwrap();
    let tun_bin = if cfg!(windows) {
        "tun2socks.exe"
    } else {
        "tun2socks"
    };
    std::fs::write(tun_dir.join(tun_bin), b"dummy").unwrap();
    if cfg!(windows) {
        std::fs::write(tun_dir.join("wintun.dll"), b"dummy").unwrap();
    }
    dir
}

#[cfg(windows)]
fn service_tun_request(ip: &str) -> Start {
    Start {
        settings: AppSettings {
            connection_mode: ConnectionMode::Tun,
            ..Default::default()
        },
        node: crate::parser::parse_single_uri(&format!("trojan://test@{ip}:443")).unwrap(),
        version: "v1".into(),
        use_service: true,
        routes: None,
    }
}

#[cfg(windows)]
fn xray_server_ip(config: &serde_json::Value) -> String {
    config["outbounds"][0]["settings"]["servers"][0]["address"]
        .as_str()
        .unwrap_or_default()
        .to_string()
}

#[test]
fn allow_domains_split_dns_routes_direct_to_router_and_lists_to_proxy() {
    let settings = AppSettings {
        routing_mode: RoutingMode::AllowDomains,
        ..Default::default()
    };
    let node = crate::parser::parse_single_uri("trojan://test@vpn.example:443").unwrap();
    let lists = crate::routing_lists::AllowDomainsRules {
        domains: vec!["domain:gemini.google.com".into()],
        ips: vec![],
    };
    let mut config = generate_xray_config_with_lists(&node, &settings, Some(&lists));

    configure_allow_domains_split_dns(
        &mut config,
        "vpn.example",
        Some("192.0.2.10"),
        &lists.domains,
        "192.168.1.1",
    );

    assert_eq!(config["dns"]["tag"], "dns-internal");
    assert_eq!(config["dns"]["hosts"]["vpn.example"], "192.0.2.10");
    assert_eq!(config["dns"]["servers"][0]["address"], "1.1.1.1");
    assert_eq!(
        config["dns"]["servers"][0]["domains"][0],
        "domain:gemini.google.com"
    );
    assert_eq!(config["dns"]["servers"][1], "192.168.1.1");

    let direct = config["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|ob| ob["tag"] == "direct")
        .unwrap();
    assert_eq!(direct["settings"]["domainStrategy"], "UseIP");
    assert!(
        config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|ob| ob["tag"] == "dns-out" && ob["protocol"] == "dns")
    );

    let rules = config["routing"]["rules"].as_array().unwrap();
    assert_eq!(rules[0]["outboundTag"], "api");
    assert_eq!(rules[1]["inboundTag"][0], "socks-in");
    assert_eq!(rules[1]["port"], "53");
    assert_eq!(rules[1]["outboundTag"], "dns-out");
    assert_eq!(rules[2]["inboundTag"][0], "dns-internal");
    assert_eq!(rules[2]["ip"][0], "1.1.1.1");
    assert_eq!(rules[2]["outboundTag"], "proxy");
    assert_eq!(rules[3]["inboundTag"][0], "dns-internal");
    assert_eq!(rules[3]["outboundTag"], "direct");
}
