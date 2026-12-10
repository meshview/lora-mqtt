# lora-mqtt

A minimal MQTT client, in Rust, for listening to LoRa meshes, Meshtastic and
MeshCore, through the brokers their nodes and observers publish to.

It does what that takes and no more:

- MQTT 3.1.1 and MQTT 5, with a clean session;
- over TCP or a WebSocket, with or without TLS (rustls);
- subscribing at QoS 0, and reading what the broker sends at any QoS,
  acknowledged;
- publishing at QoS 0, with a last will for when the client is gone without
  a word, so that an observer can be told offline;
- keeping the connection alive, and telling when the broker goes silent;
- reaching the broker at whichever of its addresses answers first, IPv6 before
  IPv4, as Happy Eyeballs does (RFC 8305).

What is not here, on purpose: sessions kept across connections, messages sent
again, QoS 1 or 2 going out, MQTT 5's extended authentication. A mesh loses
packets all the time, and a listener or an observer that loses a few while
reconnecting is no worse for it. Reconnecting is the
caller's, as is how long to wait before it.

Its dependencies are Tokio and, with the `tls` feature (on by default), rustls
through tokio-rustls. The WebSocket, the little of RFC 6455 MQTT takes, is its
own.

## Usage

```rust
use lora_mqtt::{Broker, Event, Options};

let broker = Broker::new("mqtt.example.org", 1883);
let mut options = Options::new("my-listener");
options.username = Some("user".into());
options.password = Some("password".into());

let mut client = lora_mqtt::connect(&broker, &options).await?;
client.subscribe("msh/EU_868/#")?;
loop {
    match client.next().await? {
        Event::Message(message) => println!("{}: {} bytes", message.topic, message.payload.len()),
        Event::Refused { topic, reason } => eprintln!("{topic}: {reason}"),
        _ => {}
    }
}
```

`Client::next` does all the work: it reads, writes what is waiting to be
written (subscriptions, acknowledgements, pings) and keeps the connection
alive. It can be cancelled at any point, as in a `select!` with a shutdown
signal, and called again, with nothing lost.

Over TLS, the rustls configuration is the caller's, with its crypto provider
and its roots; rustls is re-exported as `lora_mqtt::rustls`:

```rust
let broker = Broker::new("mqtt.example.org", 443)
    .tls(Arc::new(config))
    .websocket("/mqtt");
```

A last will is what the broker publishes for the client when its connection
drops without a DISCONNECT, as an observer's status going offline:

```rust
options.will = Some(Will::new("meshcore/XXX/KEY/status", r#"{"status":"offline"}"#).retained());
```

Some brokers only speak MQTT 3.1.1 and refuse MQTT 5, which is the default;
`options.version = Version::V311` for those.

The `listen` example prints what a broker sends:

```sh
cargo run --example listen -- mqtt.example.org 443 'meshcore/#' --tls --ws / \
    --user USER --password PASSWORD --v311
```

## License

GNU General Public License, version 3 or later. See [LICENSE](LICENSE).
