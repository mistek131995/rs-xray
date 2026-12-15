use super::*;

#[tokio::test]
async fn service_tun_switch_installs_new_routes_before_xray_and_prunes_after() {
    use std::sync::{Arc, Mutex};

    let dir = setup_fake_session_dir();
    let mut session = Session::new(dir.path());
    let events: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let xray_events = events.clone();
    session.xray.set_fake_start(move |cfg| {
        xray_events
            .lock()
            .unwrap()
            .push(format!("xray:{}", xray_server_ip(cfg)));
        Ok(())
    });

    let (tx, _) = mpsc::unbounded_channel();
    let svc_events = events.clone();
    session
        .start_with_service(service_tun_request("192.0.2.1"), tx.clone(), async |req| {
            if let ServiceRequest::StartTun { bypass_ips, .. } = req {
                svc_events
                    .lock()
                    .unwrap()
                    .push(format!("start:{bypass_ips:?}"));
            }
            Ok(ServiceResponse {
                ok: true,
                tun_running: true,
                message: "ok".into(),
                logs: vec![],
            })
        })
        .await
        .unwrap();
    events.lock().unwrap().clear();

    let svc_events = events.clone();
    session
        .start_with_service(service_tun_request("192.0.2.2"), tx, async |req| {
            if let ServiceRequest::UpdateBypassRoutes { bypass_ips, .. } = req {
                let ips: Vec<String> = bypass_ips.iter().map(ToString::to_string).collect();
                svc_events.lock().unwrap().push(format!("routes:{ips:?}"));
            }
            Ok(ServiceResponse {
                ok: true,
                tun_running: true,
                message: "ok".into(),
                logs: vec![],
            })
        })
        .await
        .unwrap();

    assert_eq!(
        *events.lock().unwrap(),
        vec![
            r#"routes:["192.0.2.1", "192.0.2.2"]"#,
            "xray:192.0.2.2",
            r#"routes:["192.0.2.2"]"#,
        ]
    );
    assert!(session.is_preserved());
}

#[tokio::test]
async fn service_tun_lost_after_switch_fails_and_is_not_preserved() {
    let dir = setup_fake_session_dir();
    let mut session = Session::new(dir.path());
    session.xray.set_fake_start(|_| Ok(()));

    let (tx, _) = mpsc::unbounded_channel();
    session
        .start_with_service(service_tun_request("192.0.2.1"), tx.clone(), async |_| {
            Ok(ServiceResponse {
                ok: true,
                tun_running: true,
                message: "ok".into(),
                logs: vec![],
            })
        })
        .await
        .unwrap();

    let mut update_calls = 0usize;
    let err = session
        .start_with_service(service_tun_request("192.0.2.2"), tx, async |req| {
            assert!(matches!(req, ServiceRequest::UpdateBypassRoutes { .. }));
            update_calls += 1;
            if update_calls == 1 {
                Ok(ServiceResponse {
                    ok: true,
                    tun_running: true,
                    message: "ok".into(),
                    logs: vec![],
                })
            } else {
                Ok(ServiceResponse {
                    ok: false,
                    tun_running: false,
                    message: "adapter gone".into(),
                    logs: vec![],
                })
            }
        })
        .await
        .unwrap_err();
    assert!(err.to_string().contains("TUN adapter stopped"));
    assert!(!session.is_preserved());
    assert!(session.state.active().is_none());
}

#[tokio::test]
async fn rollback_restores_previous_xray_and_routes_when_new_xray_fails() {
    let dir = setup_fake_session_dir();
    let mut session = Session::new(dir.path());
    session.xray.set_fake_start(|cfg| {
        if xray_server_ip(cfg) == "192.0.2.2" {
            bail!("new xray failed");
        }
        Ok(())
    });

    let (tx, _) = mpsc::unbounded_channel();
    session
        .start_with_service(service_tun_request("192.0.2.1"), tx.clone(), async |_| {
            Ok(ServiceResponse {
                ok: true,
                tun_running: true,
                message: "ok".into(),
                logs: vec![],
            })
        })
        .await
        .unwrap();

    let mut route_updates = Vec::new();
    let err = session
        .start_with_service(service_tun_request("192.0.2.2"), tx, async |req| {
            if let ServiceRequest::UpdateBypassRoutes { bypass_ips, .. } = req {
                route_updates.push(
                    bypass_ips
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>(),
                );
            }
            Ok(ServiceResponse {
                ok: true,
                tun_running: true,
                message: "ok".into(),
                logs: vec![],
            })
        })
        .await
        .unwrap_err();

    assert!(err.to_string().contains("new xray failed"));
    assert_eq!(
        route_updates,
        vec![
            vec!["192.0.2.1".to_string(), "192.0.2.2".to_string()],
            vec!["192.0.2.1".to_string()],
        ]
    );
    assert!(session.is_preserved());
    assert_eq!(session.state.active().unwrap().ips, vec!["192.0.2.1"]);
}

#[tokio::test]
async fn rollback_fails_and_cleans_up_if_tun_is_lost_during_rollback() {
    let dir = setup_fake_session_dir();
    let mut session = Session::new(dir.path());
    session.xray.set_fake_start(|cfg| {
        if xray_server_ip(cfg) == "192.0.2.2" {
            bail!("new xray failed");
        }
        Ok(())
    });

    let (tx, _) = mpsc::unbounded_channel();
    session
        .start_with_service(service_tun_request("192.0.2.1"), tx.clone(), async |_| {
            Ok(ServiceResponse {
                ok: true,
                tun_running: true,
                message: "ok".into(),
                logs: vec![],
            })
        })
        .await
        .unwrap();

    let mut update_calls = 0usize;
    let err = session
        .start_with_service(
            service_tun_request("192.0.2.2"),
            tx,
            async |req| match req {
                ServiceRequest::UpdateBypassRoutes { .. } => {
                    update_calls += 1;
                    if update_calls == 1 {
                        Ok(ServiceResponse {
                            ok: true,
                            tun_running: true,
                            message: "ok".into(),
                            logs: vec![],
                        })
                    } else {
                        Ok(ServiceResponse {
                            ok: false,
                            tun_running: false,
                            message: "adapter lost".into(),
                            logs: vec![],
                        })
                    }
                }
                _ => Ok(ServiceResponse {
                    ok: true,
                    tun_running: false,
                    message: "stopped".into(),
                    logs: vec![],
                }),
            },
        )
        .await
        .unwrap_err();

    assert!(err.to_string().contains("Rollback failed"));
    assert!(!session.is_preserved());
    assert!(!session.xray.is_running());
    assert!(session.state.active().is_none());
}

#[tokio::test]
async fn first_tun_start_failure_is_not_preserved() {
    let dir = setup_fake_session_dir();
    let mut session = Session::new(dir.path());
    session.xray.set_fake_start(|_| Ok(()));

    let (tx, _) = mpsc::unbounded_channel();
    let err = session
        .start_with_service(service_tun_request("192.0.2.1"), tx, async |req| {
            assert!(matches!(req, ServiceRequest::StartTun { .. }));
            Ok(ServiceResponse {
                ok: false,
                tun_running: false,
                message: "wintun init failed".into(),
                logs: vec![],
            })
        })
        .await
        .unwrap_err();

    assert!(err.to_string().contains("wintun init failed"));
    assert!(!session.is_preserved());
    assert!(session.state.active().is_none());
}

#[tokio::test]
async fn service_offline_before_switch_is_not_preserved() {
    let dir = setup_fake_session_dir();
    let mut session = Session::new(dir.path());
    session.xray.set_fake_start(|_| Ok(()));
    let (tx, _) = mpsc::unbounded_channel();
    session
        .start_with_service(service_tun_request("192.0.2.1"), tx.clone(), async |_| {
            Ok(ServiceResponse {
                ok: true,
                tun_running: true,
                message: "ok".into(),
                logs: vec![],
            })
        })
        .await
        .unwrap();

    let err = session
        .start_with_service(service_tun_request("192.0.2.2"), tx, async |_| {
            bail!("service offline")
        })
        .await
        .unwrap_err();
    assert!(err.to_string().contains("service offline"));
    assert!(!session.is_preserved());
    assert!(session.state.active().is_none());
}

#[tokio::test]
async fn adapter_lost_during_route_undo_is_not_preserved() {
    let dir = setup_fake_session_dir();
    let mut session = Session::new(dir.path());
    session.xray.set_fake_start(|_| Ok(()));
    let (tx, _) = mpsc::unbounded_channel();
    session
        .start_with_service(service_tun_request("192.0.2.1"), tx.clone(), async |_| {
            Ok(ServiceResponse {
                ok: true,
                tun_running: true,
                message: "ok".into(),
                logs: vec![],
            })
        })
        .await
        .unwrap();

    let mut calls = 0usize;
    session
        .start_with_service(service_tun_request("192.0.2.2"), tx, async |_| {
            calls += 1;
            Ok(ServiceResponse {
                ok: false,
                tun_running: calls == 1,
                message: "route failure".into(),
                logs: vec![],
            })
        })
        .await
        .unwrap_err();
    assert_eq!(calls, 2);
    assert!(!session.is_preserved());
    assert!(session.state.active().is_none());
}

#[tokio::test]
async fn lost_final_service_reply_keeps_owner_so_stop_sends_stop_tun() {
    let dir = setup_fake_session_dir();
    let mut session = Session::new(dir.path());
    session.xray.set_fake_start(|_| Ok(()));
    let (tx, _) = mpsc::unbounded_channel();
    session
        .start_with_service(service_tun_request("192.0.2.1"), tx.clone(), async |_| {
            Ok(ServiceResponse {
                ok: true,
                tun_running: true,
                message: "ok".into(),
                logs: vec![],
            })
        })
        .await
        .unwrap();

    let mut updates = 0usize;
    let mut stop_tun_sent = false;
    let mut svc = async |req| {
        if matches!(req, ServiceRequest::StopTun) {
            stop_tun_sent = true;
            return Ok(ServiceResponse {
                ok: true,
                tun_running: false,
                message: "stopped".into(),
                logs: vec![],
            });
        }
        updates += 1;
        if updates == 2 {
            bail!("lost final reply");
        }
        Ok(ServiceResponse {
            ok: true,
            tun_running: true,
            message: "ok".into(),
            logs: vec![],
        })
    };

    session
        .start_with_service(service_tun_request("192.0.2.2"), tx, &mut svc)
        .await
        .unwrap_err();
    assert!(!session.is_preserved());
    session.stop_with_service(&mut svc).await.unwrap();
    assert!(!session.xray.is_running());
    assert!(stop_tun_sent, "cleanup completed without StopTun");
}

#[tokio::test]
async fn local_tun_exit_during_route_prune_fails_switch() {
    let dir = setup_fake_session_dir();
    let mut session = Session::new(dir.path());
    session.xray.set_fake_start(|_| Ok(()));
    session.tun.enable_fake_mode();
    let (tx, _) = mpsc::unbounded_channel();

    let mut first = service_tun_request("192.0.2.1");
    first.use_service = false;
    let mut second = service_tun_request("192.0.2.2");
    second.use_service = false;

    session
        .start_with_service(first, tx.clone(), async |_| unreachable!())
        .await
        .unwrap();
    session.tun.exit_on_prune = true;

    let result = session
        .start_with_service(second, tx, async |_| unreachable!())
        .await;
    assert!(!session.tun.is_running());
    assert!(result.is_err());
    assert!(!session.is_preserved());
    assert!(session.state.active().is_none());
}

#[tokio::test]
async fn explicit_service_tun_exit_still_sends_stop_tun_for_cleanup() {
    let dir = setup_fake_session_dir();
    let mut session = Session::new(dir.path());
    session.xray.set_fake_start(|_| Ok(()));
    let (tx, _) = mpsc::unbounded_channel();
    session
        .start_with_service(service_tun_request("192.0.2.1"), tx.clone(), async |_| {
            Ok(ServiceResponse {
                ok: true,
                tun_running: true,
                message: "ok".into(),
                logs: vec![],
            })
        })
        .await
        .unwrap();

    let mut calls = 0usize;
    let mut stop_tun_sent = false;
    let mut svc = async |req| match req {
        ServiceRequest::StopTun => {
            stop_tun_sent = true;
            Ok(ServiceResponse {
                ok: true,
                tun_running: false,
                message: "stopped".into(),
                logs: vec![],
            })
        }
        ServiceRequest::UpdateBypassRoutes { .. } => {
            calls += 1;
            Ok(ServiceResponse {
                ok: true,
                tun_running: calls == 1,
                message: "ok".into(),
                logs: vec![],
            })
        }
        _ => unreachable!(),
    };

    session
        .start_with_service(service_tun_request("192.0.2.2"), tx, &mut svc)
        .await
        .unwrap_err();
    assert!(!session.is_preserved());
    session.stop_with_service(&mut svc).await.unwrap();
    assert_eq!(calls, 2);
    assert!(stop_tun_sent);
}

#[tokio::test]
async fn service_prune_failure_fails_switch_instead_of_leaving_stale_route() {
    let dir = setup_fake_session_dir();
    let mut session = Session::new(dir.path());
    session.xray.set_fake_start(|_| Ok(()));
    let (tx, _) = mpsc::unbounded_channel();
    session
        .start_with_service(service_tun_request("192.0.2.1"), tx.clone(), async |_| {
            Ok(ServiceResponse {
                ok: true,
                tun_running: true,
                message: "ok".into(),
                logs: vec![],
            })
        })
        .await
        .unwrap();

    let mut svc = async |req| match req {
        ServiceRequest::UpdateBypassRoutes { bypass_ips, .. } => {
            if bypass_ips.len() == 1 && bypass_ips[0].to_string() == "192.0.2.2" {
                return Ok(ServiceResponse {
                    ok: false,
                    tun_running: true,
                    message: "route delete failed".into(),
                    logs: vec![],
                });
            }
            Ok(ServiceResponse {
                ok: true,
                tun_running: true,
                message: "ok".into(),
                logs: vec![],
            })
        }
        ServiceRequest::StopTun => Ok(ServiceResponse {
            ok: true,
            tun_running: false,
            message: "stopped".into(),
            logs: vec![],
        }),
        _ => unreachable!(),
    };

    let err = session
        .start_with_service(service_tun_request("192.0.2.2"), tx, &mut svc)
        .await
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("Failed to remove old bypass routes")
    );
    assert!(!session.is_preserved());
    assert!(session.state.active().is_none());
}
