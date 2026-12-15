use super::*;
fn reply(ok: bool, tun_running: bool) -> Result<ServiceResponse> {
    Ok(ServiceResponse {
        ok,
        tun_running,
        message: "test".into(),
        logs: vec![],
    })
}
pub(super) async fn setup_review(
    local: bool,
) -> (tempfile::TempDir, Session, Start, UnboundedSender<String>) {
    let dir = setup_fake_session_dir();
    let mut s = Session::new(dir.path());
    s.xray.set_fake_start(|_| Ok(()));
    let (tx, _) = mpsc::unbounded_channel();
    let mut a = service_tun_request("192.0.2.1");
    let mut b = service_tun_request("192.0.2.2");
    if local {
        s.tun.enable_fake_mode();
    }
    a.use_service = !local;
    b.use_service = !local;
    s.start_with_service(a, tx.clone(), async |_| reply(true, true))
        .await
        .unwrap();
    (dir, s, b, tx)
}
#[tokio::test]
async fn service_hot_switch_survives_missing_old_routes_in_both_directions() {
    let (dir, mut session, _, tx) = setup_review(false).await;
    let mut tun = TunManager::new(dir.path());
    tun.simulate_missing_routes();
    tun.update_bypass_routes(&["192.0.2.1".into()])
        .await
        .unwrap();
    let mut updates = Vec::new();
    for ip in ["192.0.2.2", "192.0.2.1"] {
        session
            .start_with_service(service_tun_request(ip), tx.clone(), async |request| {
                let ServiceRequest::UpdateBypassRoutes { bypass_ips, .. } = request else {
                    panic!("hot switch must keep the adapter running");
                };
                let ips: Vec<_> = bypass_ips.iter().map(ToString::to_string).collect();
                tun.update_bypass_routes(&ips).await?;
                updates.push(ips);
                reply(true, true)
            })
            .await
            .unwrap();
        assert_eq!(session.state.active().unwrap().ips, [ip]);
        assert!(session.xray.is_running());
    }
    assert_eq!(updates.len(), 4);
    assert_eq!(updates[0], ["192.0.2.1", "192.0.2.2"]);
    assert_eq!(updates[1], ["192.0.2.2"]);
    assert_eq!(updates[2], ["192.0.2.2", "192.0.2.1"]);
    assert_eq!(updates[3], ["192.0.2.1"]);
}

#[tokio::test]
async fn rollback_detects_adapter_loss_while_restarting_previous_xray() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let (_dir, mut session, next, tx) = setup_review(false).await;
    let running = Arc::new(AtomicBool::new(true));
    let adapter = running.clone();
    session.xray.set_fake_start(move |config| {
        if xray_server_ip(config) == "192.0.2.2" {
            bail!("new Xray failed");
        }
        adapter.store(false, Ordering::SeqCst);
        Ok(())
    });
    let mut stopped = false;
    let err = session
        .start_with_service(next, tx, async |request| match request {
            ServiceRequest::UpdateBypassRoutes { .. } | ServiceRequest::Status => {
                reply(true, running.load(Ordering::SeqCst))
            }
            ServiceRequest::StopTun => {
                stopped = true;
                reply(true, false)
            }
            _ => unreachable!(),
        })
        .await
        .unwrap_err();
    assert!(!running.load(Ordering::SeqCst));
    assert!(
        err.to_string()
            .contains("TUN adapter stopped during rollback")
    );
    assert!(stopped);
    assert!(!session.is_preserved());
    assert!(!session.xray.is_running());
}

#[tokio::test]
async fn service_offline_before_switch() {
    let (_dir, mut s, b, tx) = setup_review(false).await;
    let e = s
        .start_with_service(b, tx, async |_| bail!("service offline"))
        .await
        .unwrap_err();
    assert!(!s.is_preserved(), "preserved despite {e}");
}
#[tokio::test]
async fn adapter_lost_during_undo() {
    let (_dir, mut s, b, tx) = setup_review(false).await;
    let mut n = 0;
    s.start_with_service(b, tx, async |_| {
        n += 1;
        reply(false, n == 1)
    })
    .await
    .unwrap_err();
    assert_eq!(n, 2);
    assert!(
        !s.is_preserved(),
        "preserved after explicit tun_running=false"
    );
}
#[tokio::test]
async fn stop_after_reply_lost() {
    let (_dir, mut s, b, tx) = setup_review(false).await;
    let mut n = 0;
    let mut stopped = false;
    let mut svc = async |req| {
        if matches!(req, ServiceRequest::StopTun) {
            stopped = true;
            return reply(true, false);
        }
        n += 1;
        if n == 2 {
            bail!("lost final reply")
        }
        reply(true, true)
    };
    s.start_with_service(b, tx, &mut svc).await.unwrap_err();
    assert!(!s.is_preserved());
    s.stop_with_service(&mut svc).await.unwrap();
    assert!(!s.xray.is_running());
    assert!(stopped, "cleanup completed without StopTun");
}
#[tokio::test]
async fn local_exit_during_prune() {
    let (_dir, mut s, b, tx) = setup_review(true).await;
    s.tun.exit_on_prune = true;
    let result = s.start_with_service(b, tx, async |_| unreachable!()).await;
    assert!(!s.tun.is_running());
    assert!(result.is_err(), "local tun stopped, returned {result:?}");
}
#[tokio::test]
async fn healthy_control() {
    let (_dir, mut s, b, tx) = setup_review(false).await;
    s.start_with_service(b, tx, async |_| reply(true, true))
        .await
        .unwrap();
    assert!(s.is_preserved());
    assert_eq!(s.state.active().unwrap().ips, vec!["192.0.2.2"]);
}
#[tokio::test]
async fn explicit_tun_exit_cleanup() {
    let (_dir, mut s, b, tx) = setup_review(false).await;
    let mut calls = 0;
    let mut stopped = false;
    let mut svc = async |req| {
        match req {
            ServiceRequest::StopTun => {
                stopped = true;
                reply(true, false)
            }
            ServiceRequest::UpdateBypassRoutes { .. } => {
                calls += 1;
                // Like the service: the route command succeeds, but the child exits.
                reply(true, calls == 1)
            }
            _ => unreachable!(),
        }
    };
    s.start_with_service(b, tx, &mut svc).await.unwrap_err();
    assert!(!s.is_preserved());
    s.stop_with_service(&mut svc).await.unwrap();
    assert_eq!(calls, 2);
    assert!(stopped, "no cleanup requested for dead service child");
}
#[tokio::test]
async fn service_prune_failed_old_route_left() {
    let (_dir, mut s, b, tx) = setup_review(false).await;
    let mut ips = vec!["192.0.2.1".to_string()];
    let mut svc = async |req| match req {
        ServiceRequest::UpdateBypassRoutes { bypass_ips, .. } => {
            if bypass_ips.len() == 1 && bypass_ips[0].to_string() == "192.0.2.2" {
                return reply(false, true);
            }
            ips = bypass_ips.iter().map(ToString::to_string).collect();
            reply(true, true)
        }
        ServiceRequest::StopTun => {
            ips.clear();
            reply(true, false)
        }
        _ => unreachable!(),
    };
    let r = s.start_with_service(b, tx, &mut svc).await;
    assert!(
        r.is_err() || ips == ["192.0.2.2"],
        "success while bypasses still include {ips:?}"
    );
}
#[tokio::test]
async fn undo_after_early_route_failure_healthy() {
    let (_dir, mut s, b, tx) = setup_review(false).await;
    let mut n = 0;
    s.start_with_service(b, tx, async |_| {
        n += 1;
        reply(n == 2, true)
    })
    .await
    .unwrap_err();
    assert_eq!(n, 2);
    assert!(s.is_preserved());
    assert_eq!(s.state.active().unwrap().ips, vec!["192.0.2.1"]);
}
#[tokio::test]
async fn service_prune_failed_then_stop_retried() {
    let (_dir, mut s, b, tx) = setup_review(false).await;
    let mut count = 0;
    let mut cleanup = 0;
    let mut svc = async |req| match req {
        ServiceRequest::UpdateBypassRoutes { .. } => {
            count += 1;
            reply(count == 1, true)
        }
        ServiceRequest::StopTun => {
            cleanup += 1;
            reply(cleanup == 2, cleanup == 1)
        }
        _ => unreachable!(),
    };
    s.start_with_service(b, tx, &mut svc).await.unwrap_err();
    assert!(!s.is_preserved());
    s.stop_with_service(&mut svc).await.unwrap_err();
    assert!(!s.xray.is_running());
    s.stop_with_service(&mut svc).await.unwrap();
    assert_eq!(cleanup, 2);
    assert_eq!(s.state.owner(), Owner::Idle);
}

#[tokio::test]
async fn status_errors_allow_recovery_but_a_missing_adapter_fails_immediately() {
    let (_dir, mut s, _, tx) = setup_review(false).await;
    let mut monitor = HealthMonitor::default();
    for _ in 0..2 {
        monitor
            .check(&mut s, &tx, async |_| bail!("offline"))
            .await
            .unwrap();
    }
    monitor
        .check(&mut s, &tx, async |req| {
            assert!(matches!(req, ServiceRequest::Status));
            reply(true, true)
        })
        .await
        .unwrap();
    for _ in 0..2 {
        monitor
            .check(&mut s, &tx, async |_| bail!("offline"))
            .await
            .unwrap();
    }
    assert!(
        monitor
            .check(&mut s, &tx, async |_| bail!("offline"))
            .await
            .is_err()
    );
    assert!(
        HealthMonitor::default()
            .check(&mut s, &tx, async |_| reply(true, false))
            .await
            .is_err()
    );
}
#[tokio::test]
async fn local_adapter_loss_is_detected_between_switches() {
    let (_dir, mut s, _, tx) = setup_review(true).await;
    s.tun.stop().await.unwrap();
    assert!(
        HealthMonitor::default()
            .check(&mut s, &tx, async |_| unreachable!())
            .await
            .is_err()
    );
}
