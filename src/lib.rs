// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Óscar García Amor <ogarcia@connectical.com>

//! A minimal MQTT client for listening to LoRa meshes, Meshtastic and
//! MeshCore, through the brokers their nodes and observers publish to.
//!
//! It does what that takes and no more: it connects with a clean session, in
//! MQTT 3.1.1 or MQTT 5, over TCP or a WebSocket, with or without TLS;
//! subscribes at QoS 0; reads what the broker sends, at any QoS, and
//! acknowledges it; publishes at QoS 0, with a last will if asked for; and
//! keeps the connection alive.
//! Nothing is kept for a session, nothing is sent again: what is lost is lost,
//! as a mesh loses it. Reconnecting is the caller's, as is how long to wait
//! before it.
//!
//! The broker is reached at whichever of its addresses answers first, IPv6
//! before IPv4, as Happy Eyeballs does (RFC 8305).
//!
//! ```no_run
//! use lora_mqtt::{Broker, Event, Options};
//!
//! # async fn run() -> Result<(), lora_mqtt::Error> {
//! let broker = Broker::new("mqtt.example.org", 1883);
//! let mut options = Options::new("my-listener");
//! options.username = Some("user".into());
//! options.password = Some("password".into());
//!
//! let mut client = lora_mqtt::connect(&broker, &options).await?;
//! client.subscribe("msh/EU_868/#")?;
//! loop {
//!     if let Event::Message(message) = client.next().await? {
//!         println!("{}: {} bytes", message.topic, message.payload.len());
//!     }
//! }
//! # }
//! ```
//!
//! With the `tls` feature, on by default, [`Broker::tls`] takes a rustls
//! configuration of the caller's making: its crypto provider and its roots.
//! rustls is re-exported, so that it is the same version.

mod client;
mod codec;
mod error;
pub mod eyeballs;
pub mod websocket;

pub use client::{Client, Event, Message};
pub use error::Error;
#[cfg(feature = "tls")]
pub use tokio_rustls::rustls;

use std::time::Duration;

/// A version of MQTT.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Version {
    V311,
    V5,
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::V311 => "MQTT 3.1.1",
            Self::V5 => "MQTT 5",
        })
    }
}

/// How to connect.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Options {
    /// MQTT 5 by default.
    pub version: Version,
    /// Two clients with the same one throw each other off the broker.
    pub client_id: String,
    pub username: Option<String>,
    /// MQTT 3.1.1 sends it only with a user.
    pub password: Option<String>,
    /// How long the broker may go without hearing from the client; a minute
    /// by default. Zero for never.
    pub keep_alive: Duration,
    /// The largest packet taken from the broker; 256 KiB by default. MQTT 5
    /// tells the broker, which then drops a larger message rather than send
    /// it; in MQTT 3.1.1 one that arrives is skipped.
    pub max_packet: u32,
    /// How long reaching the broker may take, and then its answer to
    /// CONNECT, each; 30 seconds by default.
    pub connect_timeout: Duration,
    /// What the broker publishes for the client when it goes without saying
    /// goodbye; none by default.
    pub will: Option<Will>,
}

impl Options {
    #[must_use]
    pub fn new(client_id: impl Into<String>) -> Self {
        Self {
            version: Version::V5,
            client_id: client_id.into(),
            username: None,
            password: None,
            keep_alive: Duration::from_secs(60),
            max_packet: 256 * 1024,
            connect_timeout: Duration::from_secs(30),
            will: None,
        }
    }
}

/// A last will: a message the broker publishes, at QoS 0, when the client
/// is gone without a DISCONNECT, as when its connection drops or it goes
/// silent. A client that disconnects leaves it unsaid.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Will {
    pub topic: String,
    pub payload: Vec<u8>,
    /// Whether the broker keeps it for those who subscribe later.
    pub retain: bool,
}

impl Will {
    /// Not retained, unless told otherwise.
    #[must_use]
    pub fn new(topic: impl Into<String>, payload: impl Into<Vec<u8>>) -> Self {
        Self {
            topic: topic.into(),
            payload: payload.into(),
            retain: false,
        }
    }

    /// Retained by the broker.
    #[must_use]
    pub fn retained(mut self) -> Self {
        self.retain = true;
        self
    }
}

/// Where the broker is, and how it is reached.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Broker {
    pub host: String,
    pub port: u16,
    /// Over a WebSocket, the path asked for.
    pub websocket: Option<String>,
    /// Over TLS, how.
    #[cfg(feature = "tls")]
    pub tls: Option<std::sync::Arc<rustls::ClientConfig>>,
}

impl Broker {
    /// Over plain TCP, unless told otherwise.
    #[must_use]
    pub fn new(host: impl Into<String>, port: u16) -> Self {
        Self {
            host: host.into(),
            port,
            websocket: None,
            #[cfg(feature = "tls")]
            tls: None,
        }
    }

    /// Over a WebSocket, asking for `path`.
    #[must_use]
    pub fn websocket(mut self, path: impl Into<String>) -> Self {
        self.websocket = Some(path.into());
        self
    }

    /// Over TLS, as `config` says.
    #[cfg(feature = "tls")]
    #[must_use]
    pub fn tls(mut self, config: std::sync::Arc<rustls::ClientConfig>) -> Self {
        self.tls = Some(config);
        self
    }

    fn secure(&self) -> bool {
        #[cfg(feature = "tls")]
        return self.tls.is_some();
        #[cfg(not(feature = "tls"))]
        return false;
    }

    /// The `Host` header of the WebSocket's handshake: the host, and its port
    /// when not the scheme's.
    fn host_header(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let default = if self.secure() { 443 } else { 80 };
        if self.port == default {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }
}

/// Connects to the broker: reaches it, TLS and WebSocket as it says, then
/// sends CONNECT and waits for its answer.
///
/// # Errors
///
/// As the broker cannot be reached, in time or at all, or refuses.
pub async fn connect(broker: &Broker, options: &Options) -> Result<Client, Error> {
    let stream = tokio::time::timeout(options.connect_timeout, open(broker))
        .await
        .map_err(|_| Error::Timeout("reaching the broker"))??;
    Client::start_boxed(stream, broker.websocket.is_some(), options).await
}

/// The stream to the broker, TLS and WebSocket set up on it.
async fn open(broker: &Broker) -> Result<Box<dyn client::Io>, Error> {
    let tcp = eyeballs::connect(&broker.host, broker.port, eyeballs::ATTEMPT_DELAY).await?;
    #[cfg(feature = "tls")]
    let mut stream: Box<dyn client::Io> = match &broker.tls {
        Some(config) => {
            let name = rustls::pki_types::ServerName::try_from(broker.host.clone())
                .map_err(|_| Error::ServerName(broker.host.clone()))?;
            let connector = tokio_rustls::TlsConnector::from(config.clone());
            Box::new(connector.connect(name, tcp).await?)
        }
        None => Box::new(tcp),
    };
    #[cfg(not(feature = "tls"))]
    let mut stream: Box<dyn client::Io> = Box::new(tcp);
    if let Some(path) = &broker.websocket {
        websocket::handshake(&mut stream, &broker.host_header(), path).await?;
    }
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// A WebSocket server played here, up to the client's CONNECT: the
    /// handshake checked, and the CONNECT in a masked binary frame.
    async fn websocket_server(listener: TcpListener, port: u16) -> tokio::net::TcpStream {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            request.push(stream.read_u8().await.unwrap());
        }
        let request = String::from_utf8(request).unwrap();
        assert!(request.starts_with("GET /mqtt HTTP/1.1\r\n"), "{request}");
        assert!(request.contains(&format!("Host: localhost:{port}\r\n")));
        assert!(request.contains("Sec-WebSocket-Protocol: mqtt\r\n"));
        let key = request
            .lines()
            .find_map(|line| line.strip_prefix("Sec-WebSocket-Key: "))
            .unwrap();
        let answer = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
             Connection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
            websocket::accept(key)
        );
        stream.write_all(answer.as_bytes()).await.unwrap();

        let mut head = [0u8; 2];
        stream.read_exact(&mut head).await.unwrap();
        assert_eq!(head[0], 0x82);
        assert_eq!(head[1] & 0x80, 0x80);
        let mut mask = [0u8; 4];
        stream.read_exact(&mut mask).await.unwrap();
        let mut connect = vec![0u8; usize::from(head[1] & 0x7f)];
        stream.read_exact(&mut connect).await.unwrap();
        let connect: Vec<u8> = connect
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ mask[i % 4])
            .collect();
        assert_eq!(&connect[..2], &[0x10, connect.len() as u8 - 2]);
        stream
    }

    /// MQTT over a WebSocket, with a server played here: the handshake, the
    /// client's frames masked, a ping answered, and a packet across frames.
    #[tokio::test]
    async fn mqtt_over_a_websocket() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let mut stream = websocket_server(listener, port).await;

            // The CONNACK; a ping; a PUBLISH in two frames.
            let mut frames = vec![0x82, 4, 0x20, 2, 0, 0, 0x89, 1, b'p'];
            frames.extend([0x02, 3, 0x30, 4, 0]);
            frames.extend([0x80, 3, 1, b't', b'x']);
            stream.write_all(&frames).await.unwrap();

            // The pong.
            let mut pong = [0u8; 7];
            stream.read_exact(&mut pong).await.unwrap();
            assert_eq!(&pong[..2], &[0x8a, 0x81]);
            assert_eq!(pong[6] ^ pong[2], b'p');
        });

        let mut options = Options::new("ws");
        options.version = Version::V311;
        let broker = Broker::new("localhost", port).websocket("/mqtt");
        let mut client = connect(&broker, &options).await.unwrap();
        assert_eq!(
            client.next().await.unwrap(),
            Event::Message(Message {
                topic: "t".into(),
                payload: b"x".to_vec(),
                retain: false
            })
        );
        let _ = tokio::time::timeout(std::time::Duration::from_millis(200), client.next()).await;
        server.await.unwrap();
    }

    /// A broker's DISCONNECT and the WebSocket's close in the same read: the
    /// reason in the DISCONNECT is the one told, not the close.
    #[tokio::test]
    async fn a_disconnect_is_told_before_the_close_after_it() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let mut stream = websocket_server(listener, port).await;
            // The CONNACK, a DISCONNECT for a session taken over, the close.
            let mut frames = vec![0x82, 5, 0x20, 3, 0, 0, 0];
            frames.extend([0x82, 4, 0xe0, 2, 0x8e, 0]);
            frames.extend([0x88, 2, 0x03, 0xe8]);
            stream.write_all(&frames).await.unwrap();
            stream
        });

        let broker = Broker::new("localhost", port).websocket("/mqtt");
        let mut client = connect(&broker, &Options::new("ws")).await.unwrap();
        let _stream = server.await.unwrap();
        assert_eq!(
            client.next().await.unwrap_err().to_string(),
            "the broker disconnected: session taken over (0x8e)"
        );
    }

    #[test]
    fn the_websocket_s_host_has_its_port_only_when_not_the_default() {
        assert_eq!(Broker::new("a.org", 80).host_header(), "a.org");
        assert_eq!(Broker::new("a.org", 8080).host_header(), "a.org:8080");
        assert_eq!(Broker::new("::1", 443).host_header(), "[::1]:443");
    }
}
