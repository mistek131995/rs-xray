use super::*;
// A private UDP round trip exercises HEV, SOCKS authentication and Xray
// without sending a health check to a third party or relying on Internet access.
#[cfg(any(target_os = "macos", test))]
pub(super) async fn bind_probe(config: &mut serde_json::Value) -> Result<tokio::net::UdpSocket> {
    use serde_json::json;
    let socket = tokio::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let port = socket.local_addr()?.port();
    config["outbounds"]
        .as_array_mut()
        .context("Missing outbounds")?
        .push(json!({
            "tag":"packet-check","protocol":"freedom",
            "settings":{"redirect":format!("127.0.0.1:{port}")}
        }));
    config["routing"]["rules"]
        .as_array_mut()
        .context("Missing rules")?
        .insert(
            0,
            json!({
                "type":"field","inboundTag":["packet-in"],"network":"udp",
                "ip":["192.0.2.1/32"],"port":port.to_string(),"outboundTag":"packet-check"
            }),
        );
    Ok(socket)
}

#[cfg(any(target_os = "macos", test))]
pub(super) async fn serve_probe(socket: tokio::net::UdpSocket) {
    let mut buf = [0u8; 17];
    while let Ok((n, peer)) = socket.recv_from(&mut buf).await {
        if n == 16 && peer.ip().is_loopback() {
            let _ = socket.send_to(&buf[..n], peer).await;
        }
    }
}

#[cfg(any(target_os = "macos", test))]
pub(super) async fn verify_bridge(port: u16, secret: &str) -> Result<()> {
    use tokio::io::AsyncReadExt;
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        let mut socket =
            tokio::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)).await?;
        socket.write_all(&[5, 1, 2]).await?;
        let mut reply = [0; 2];
        socket.read_exact(&mut reply).await?;
        anyhow::ensure!(
            reply == [5, 2],
            "Tunnel SOCKS endpoint does not require authentication"
        );
        let mut login = b"\x01\x06rsxray".to_vec();
        login.push(u8::try_from(secret.len())?);
        login.extend_from_slice(secret.as_bytes());
        socket.write_all(&login).await?;
        socket.read_exact(&mut reply).await?;
        anyhow::ensure!(reply == [1, 0], "Tunnel SOCKS authentication failed");
        Ok(())
    })
    .await
    .context("Tunnel SOCKS handshake timed out")?
}

#[cfg(any(target_os = "macos", test))]
pub(super) fn prepare_tunnel(
    config: &mut serde_json::Value,
    interface: String,
    settings: &AppSettings,
) -> Result<(u16, String, String)> {
    use serde_json::json;
    use std::net::{Ipv4Addr, TcpListener};
    // Leave the public local SOCKS port unchanged. The extension gets a
    // fresh authenticated loopback endpoint for this one session only.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let port = listener.local_addr()?.port();
    anyhow::ensure!(
        ![settings.socks_port, settings.http_port, settings.api_port].contains(&port),
        "Tunnel port collision, retry connection"
    );
    let secret = uuid::Uuid::new_v4().to_string();
    config["inbounds"].as_array_mut().context("Missing inbounds")?.push(json!({
        "tag":"packet-in", "listen":"127.0.0.1", "port":port, "protocol":"socks",
        "settings":{"auth":"password","accounts":[{"user":"rsxray","pass":secret}],"udp":true,"ip":"127.0.0.1"},
        "sniffing":{"enabled":true,"destOverride":["http","tls","quic"],"routeOnly":true}
    }));
    for outbound in config["outbounds"]
        .as_array_mut()
        .context("Missing outbounds")?
    {
        if matches!(outbound["tag"].as_str(), Some("direct" | "proxy")) {
            outbound["streamSettings"]["sockopt"]["interface"] = json!(interface);
        }
    }
    // DNS traffic must not fall into the direct catch-all of list routing.
    config["routing"]["rules"]
        .as_array_mut()
        .context("Missing rules")?
        .insert(
            0,
            json!({
                "type":"field","inboundTag":["packet-in"],"port":"53","outboundTag":"proxy"
            }),
        );
    Ok((port, interface, secret))
}
