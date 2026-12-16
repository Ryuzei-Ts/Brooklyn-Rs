use reqwest::Client;
use socket2::{Domain, Protocol, Socket, Type};
use std::net::ToSocketAddrs;
use std::time::Duration;
use tokio::net::TcpStream;

pub async fn connect_low_latency_tcp(host_port: &str) -> Result<TcpStream, String> {
    let addr = host_port
        .to_socket_addrs()
        .map_err(|e| e.to_string())?
        .next()
        .ok_or("No se pudo resolver DNS")?;

    let domain = if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };

    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))
        .map_err(|e| e.to_string())?;

    socket.set_nodelay(true).map_err(|e| e.to_string())?;
    socket
        .set_recv_buffer_size(262_144)
        .map_err(|e| e.to_string())?;
    socket
        .set_send_buffer_size(262_144)
        .map_err(|e| e.to_string())?;
    socket.set_keepalive(true).map_err(|e| e.to_string())?;

    let addr_clone = addr;
    let connected_socket = tokio::task::spawn_blocking(move || {
        socket
            .connect_timeout(&addr_clone.into(), Duration::from_secs(10))
            .map_err(|e| e.to_string())?;
        socket.set_nonblocking(true).map_err(|e| e.to_string())?;
        Ok::<std::net::TcpStream, String>(socket.into())
    })
    .await
    .map_err(|e| e.to_string())??;

    TcpStream::from_std(connected_socket).map_err(|e| e.to_string())
}

pub fn build_fast_http_client() -> Client {
    Client::builder()
        .tcp_nodelay(true)
        .pool_max_idle_per_host(16)
        .pool_idle_timeout(Duration::from_secs(90))
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(60))
        .user_agent("WhatsApp/2.2413.51 Mozilla/5.0")
        .build()
        .unwrap()
}
