// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Óscar García Amor <ogarcia@connectical.com>

//! Listens to a broker and prints what arrives, one line a message.
//!
//! ```text
//! cargo run --example listen -- HOST PORT TOPIC... [--tls] [--ws PATH]
//!     [--user USER] [--password PASSWORD] [--v311]
//! ```

use lora_mqtt::{Broker, Event, Options, Version, rustls};
use std::sync::Arc;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let usage = "usage: listen HOST PORT TOPIC... [--tls] [--ws PATH] \
                 [--user USER] [--password PASSWORD] [--v311]";
    let host = args.next().ok_or(usage)?;
    let port: u16 = args.next().ok_or(usage)?.parse()?;
    let mut broker = Broker::new(host, port);
    let mut options = Options::new(format!("lora-mqtt-listen-{}", std::process::id()));
    let mut topics = Vec::new();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--tls" => {
                let roots = rustls::RootCertStore {
                    roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
                };
                // ring, which rustls 0.23.48 deprecates for having no
                // post-quantum key exchange; no broker asks for one yet, and
                // aws-lc, the other, wants cmake to build.
                #[allow(deprecated)]
                let provider = rustls::crypto::ring::default_provider();
                let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
                    .with_safe_default_protocol_versions()?
                    .with_root_certificates(roots)
                    .with_no_client_auth();
                broker = broker.tls(Arc::new(config));
            }
            "--ws" => broker = broker.websocket(args.next().ok_or(usage)?),
            "--user" => options.username = Some(args.next().ok_or(usage)?),
            "--password" => options.password = Some(args.next().ok_or(usage)?),
            "--v311" => options.version = Version::V311,
            _ => topics.push(arg),
        }
    }
    if topics.is_empty() {
        return Err(usage.into());
    }

    let mut client = lora_mqtt::connect(&broker, &options).await?;
    eprintln!("connected with {}", client.version());
    for topic in &topics {
        client.subscribe(topic)?;
    }
    loop {
        match client.next().await? {
            Event::Message(message) => println!(
                "{}{}: {}",
                message.topic,
                if message.retain { " (retained)" } else { "" },
                String::from_utf8_lossy(&message.payload)
            ),
            Event::Refused { topic, reason } => eprintln!("{topic}: refused, {reason}"),
            _ => {}
        }
    }
}
