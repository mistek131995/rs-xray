use super::*;

fn version(s: &str) -> Version {
    Version::parse(s).unwrap()
}
fn now() -> DateTime<Utc> {
    DateTime::from_timestamp(1_800_000_000, 0).unwrap()
}
fn release(tag: &str) -> Release {
    Release {
        tag_name: tag.into(),
        draft: false,
        prerelease: false,
        assets: vec![Asset {
            name: ARCHIVE.into(),
        }],
    }
}

#[test]
fn requires_an_asset_for_this_architecture() {
    let mut r = release("v0.5.0");
    r.assets = [
        "rsxray-windows-x64.zip",
        "rsxray-macos-arm64.dmg",
        "rsxray-macos-x64.dmg",
    ]
    .into_iter()
    .map(|name| Asset { name: name.into() })
    .collect();
    let current = version("0.4.1");
    r.assets.retain(|a| a.name != ARCHIVE);
    assert_eq!(r.assets.len(), 2);
    assert_eq!(evaluate(r, &current), Err(CheckError::PendingAssets));
}

#[test]
fn compares_semver_and_replaces_previous_result() {
    let mut cache = Cache::restore(None, version("0.4.9"));
    cache.record(evaluate(release("v0.4.10"), &cache.current), now());
    assert_eq!(
        cache.release_url().unwrap(),
        "https://github.com/mistek131995/rs-xray/releases/tag/v0.4.10"
    );
    for tag in ["v0.4.9", "v0.3.0"] {
        cache.record(evaluate(release(tag), &cache.current), now());
        assert_eq!(cache.release_url(), None);
    }
    let mut rc = Cache::restore(None, version("0.5.0-rc.1"));
    rc.record(evaluate(release("v0.5.0"), &rc.current), now());
    assert!(rc.available().is_some());
}

#[test]
fn filters_nonstable_and_incomplete_publications() {
    let current = version("0.4.9");
    for tag in [
        "0.5.0",
        "vv0.5.0",
        "v0.5.0-rc.1",
        "v0.5.0+build",
        "v1.0.0/path",
        "v01.0.0",
    ] {
        assert_eq!(evaluate(release(tag), &current), Err(CheckError::Invalid));
    }
    let mut r = release("v0.5.0");
    r.draft = true;
    assert_eq!(evaluate(r, &current), Err(CheckError::Invalid));
    let mut r = release("v0.5.0");
    r.prerelease = true;
    assert_eq!(evaluate(r, &current), Err(CheckError::Invalid));
    let mut r = release("v0.5.0");
    r.assets[0].name = "rsxray.exe".into();
    assert_eq!(evaluate(r, &current), Err(CheckError::PendingAssets));
}

#[test]
fn persists_daily_schedule_and_keeps_success_after_error() {
    let current = version("1.0.0");
    let mut cache = Cache::restore(None, current.clone());
    assert!(cache.allowed(false, now()));
    cache.record(Ok(version("1.0.1")), now());
    let mut cache = Cache::restore(
        serde_json::from_slice(&serde_json::to_vec(&cache).unwrap()).unwrap(),
        current,
    );
    assert!(!cache.allowed(false, now() + Duration::hours(23)));
    assert!(cache.allowed(false, now() + Duration::hours(24)));
    assert!(cache.allowed(true, now()));
    cache.record(Err(CheckError::Network), now() + Duration::minutes(5));
    assert_eq!(cache.last_success(), Some(now()));
    assert!(cache.available().is_some());
    assert!(!cache.allowed(false, now() + Duration::hours(1)));
    assert!(cache.allowed(false, now() + Duration::minutes(65)));
    let upgraded = Cache::restore(Some(cache), version("1.0.1"));
    assert!(upgraded.allowed(false, now()));
    assert!(upgraded.available().is_none());
}

#[test]
fn rate_limit_survives_upgrade_and_blocks_manual_requests() {
    let mut headers = HeaderMap::new();
    headers.insert("retry-after", "60".parse().unwrap());
    headers.insert("x-ratelimit-reset", "1800000120".parse().unwrap());
    let mut cache = Cache::restore(None, version("1.0.0"));
    cache.record(
        Err(status_error(StatusCode::FORBIDDEN, &headers, now())),
        now(),
    );
    let cache = Cache::restore(Some(cache), version("1.0.1"));
    for manual in [false, true] {
        assert!(!cache.allowed(manual, now() + Duration::seconds(119)));
        assert!(cache.allowed(manual, now() + Duration::seconds(120)));
    }
    let empty = HeaderMap::new();
    assert_eq!(
        status_error(StatusCode::TOO_MANY_REQUESTS, &empty, now()),
        CheckError::Limited(now() + Duration::hours(1))
    );
    assert_eq!(
        status_error(StatusCode::FORBIDDEN, &empty, now()),
        CheckError::Rejected
    );
}

async fn simulated(status: u16, body: &str) -> CheckResult {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/latest", listener.local_addr().unwrap());
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(std::time::Duration::from_secs(2))
        .build()
        .unwrap();
    let server = async {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            request.push(socket.read_u8().await.unwrap());
        }
        let reply = format!(
            "HTTP/1.1 {status} Test\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        socket.write_all(reply.as_bytes()).await.unwrap();
    };
    let current = version("0.4.1");
    let (_, result) = tokio::join!(server, fetch(&client, &endpoint, &current));
    result
}

#[tokio::test]
async fn handles_github_responses() {
    let body = r#"{"tag_name":"v0.4.2","draft":false,"prerelease":false,"assets":[{"name":"__ARCHIVE__"}]}"#;
    assert_eq!(
        simulated(200, &body.replace("__ARCHIVE__", ARCHIVE)).await,
        Ok(version("0.4.2"))
    );
    assert_eq!(simulated(200, "{").await, Err(CheckError::Invalid));
    assert_eq!(simulated(404, "").await, Err(CheckError::Missing));
    assert_eq!(simulated(503, "").await, Err(CheckError::Network));
}

#[tokio::test]
async fn timeout_is_not_a_success() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/latest", listener.local_addr().unwrap());
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(std::time::Duration::from_millis(100))
        .build()
        .unwrap();
    assert_eq!(
        fetch(&client, &endpoint, &version("0.4.1")).await,
        Err(CheckError::Network)
    );
}
