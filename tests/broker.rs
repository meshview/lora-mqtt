// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Óscar García Amor <ogarcia@connectical.com>

//! The client against a broker played here, byte by byte as MQTT has it.

use lora_mqtt::{Broker, Error, Event, Message, Options, Version};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Reads one packet: its first byte and its body.
async fn read(stream: &mut TcpStream) -> (u8, Vec<u8>) {
    let first = stream.read_u8().await.unwrap();
    let mut size = 0usize;
    for shift in (0..4).map(|i| 7 * i) {
        let byte = stream.read_u8().await.unwrap();
        size |= usize::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            break;
        }
    }
    let mut body = vec![0; size];
    stream.read_exact(&mut body).await.unwrap();
    (first, body)
}

/// A packet, its length written as MQTT writes it.
fn packet(first: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![first];
    let mut n = body.len();
    loop {
        let mut byte = (n % 128) as u8;
        n /= 128;
        if n > 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if n == 0 {
            break;
        }
    }
    out.extend(body);
    out
}

/// A PUBLISH, as a broker speaking `version` sends it.
fn publish(version: Version, topic: &str, id: Option<u16>, payload: &[u8]) -> Vec<u8> {
    let mut body = (topic.len() as u16).to_be_bytes().to_vec();
    body.extend(topic.as_bytes());
    if let Some(id) = id {
        body.extend(id.to_be_bytes());
    }
    if version == Version::V5 {
        // A property, to be skipped: the payload is UTF-8.
        body.extend([2, 0x01, 1]);
    }
    body.extend(payload);
    packet(if id.is_some() { 0x32 } else { 0x30 }, &body)
}

/// A broker on the loopback, and options to reach it with.
async fn listening(version: Version) -> (TcpListener, Broker, Options) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut options = Options::new("test");
    options.version = version;
    (listener, Broker::new("localhost", port), options)
}

/// Accepts the client and its CONNECT, answering it with `connack`.
async fn accept(listener: &TcpListener, connack: &[u8]) -> (TcpStream, Vec<u8>) {
    let (mut stream, _) = listener.accept().await.unwrap();
    let (first, connect) = read(&mut stream).await;
    assert_eq!(first, 0x10);
    stream.write_all(connack).await.unwrap();
    (stream, connect)
}

fn message(topic: &str, payload: &[u8]) -> Event {
    Event::Message(Message {
        topic: topic.into(),
        payload: payload.to_vec(),
        retain: false,
    })
}

#[tokio::test]
async fn it_subscribes_reads_and_acknowledges_in_mqtt_5() {
    let (listener, broker, mut options) = listening(Version::V5).await;
    options.username = Some("user".into());
    options.password = Some("secret".into());
    let server = tokio::spawn(async move {
        // Accepted, the keep-alive set by the broker to 30 seconds.
        let (mut stream, connect) = accept(&listener, &packet(0x20, &[0, 0, 3, 0x13, 0, 30])).await;
        assert_eq!(connect[6], 5);
        let (first, subscribe) = read(&mut stream).await;
        assert_eq!(first, 0x82);
        assert_eq!(&subscribe[..2], &[0, 1]);
        let (_, refused) = read(&mut stream).await;
        assert_eq!(&refused[..2], &[0, 2]);
        stream
            .write_all(&packet(0x90, &[0, 1, 0, 0]))
            .await
            .unwrap();
        stream
            .write_all(&packet(0x90, &[0, 2, 0, 0x87]))
            .await
            .unwrap();
        stream
            .write_all(&publish(Version::V5, "a/b", None, b"one"))
            .await
            .unwrap();
        stream
            .write_all(&publish(Version::V5, "a/c", Some(7), b"two"))
            .await
            .unwrap();
        // The second acknowledged.
        assert_eq!(read(&mut stream).await, (0x40, vec![0, 7]));
        // Then the client leaving.
        assert_eq!(read(&mut stream).await, (0xe0, vec![]));
    });

    let mut client = lora_mqtt::connect(&broker, &options).await.unwrap();
    assert_eq!(client.version(), Version::V5);
    assert_eq!(client.keep_alive(), Duration::from_secs(30));
    client.subscribe("a/#").unwrap();
    client.subscribe("secret/#").unwrap();
    assert_eq!(
        client.next().await.unwrap(),
        Event::Refused {
            topic: "secret/#".into(),
            reason: "not authorized (0x87)".into()
        }
    );
    assert_eq!(client.next().await.unwrap(), message("a/b", b"one"));
    assert_eq!(client.next().await.unwrap(), message("a/c", b"two"));
    // The PUBACK goes out as the client goes on reading.
    let _ = tokio::time::timeout(Duration::from_millis(200), client.next()).await;
    client.disconnect().await;
    server.await.unwrap();
}

#[tokio::test]
async fn a_refusal_is_told_in_words() {
    let (listener, broker, options) = listening(Version::V311).await;
    let server = tokio::spawn(async move {
        let (_stream, connect) = accept(&listener, &packet(0x20, &[0, 4])).await;
        assert_eq!(connect[6], 4);
    });
    let error = lora_mqtt::connect(&broker, &options).await.err().unwrap();
    assert_eq!(
        error.to_string(),
        "the broker refused the connection: bad user name or password (0x04)"
    );
    server.await.unwrap();

    // A broker that does not speak MQTT 5 answers it in 3.1.1.
    let (listener, broker, options) = listening(Version::V5).await;
    tokio::spawn(async move {
        let _ = accept(&listener, &packet(0x20, &[0, 1])).await;
    });
    let error = lora_mqtt::connect(&broker, &options).await.err().unwrap();
    assert!(matches!(error, Error::Refused(why) if why.starts_with("protocol version")));
}

#[tokio::test]
async fn a_packet_too_large_is_skipped_and_the_next_one_read() {
    let (listener, broker, mut options) = listening(Version::V311).await;
    options.max_packet = 1024;
    tokio::spawn(async move {
        let (mut stream, _) = accept(&listener, &packet(0x20, &[0, 0])).await;
        let mut both = publish(Version::V311, "big", None, &[0; 100_000]);
        both.extend(publish(Version::V311, "small", None, b"x"));
        stream.write_all(&both).await.unwrap();
        let _ = read(&mut stream).await;
    });
    let mut client = lora_mqtt::connect(&broker, &options).await.unwrap();
    assert_eq!(client.next().await.unwrap(), message("small", b"x"));
}

#[tokio::test]
async fn it_pings_and_gives_up_on_a_silent_broker() {
    let (listener, broker, mut options) = listening(Version::V311).await;
    options.keep_alive = Duration::from_secs(1);
    let server = tokio::spawn(async move {
        let (mut stream, _) = accept(&listener, &packet(0x20, &[0, 0])).await;
        // A ping halfway through, answered; another, not.
        assert_eq!(read(&mut stream).await, (0xc0, vec![]));
        stream.write_all(&[0xd0, 0]).await.unwrap();
        assert_eq!(read(&mut stream).await, (0xc0, vec![]));
        stream
    });
    let mut client = lora_mqtt::connect(&broker, &options).await.unwrap();
    let started = std::time::Instant::now();
    let error = client.next().await.unwrap_err();
    assert!(matches!(error, Error::Timeout(_)), "{error}");
    // Half as long again as the keep-alive after the last word.
    let waited = started.elapsed();
    assert!(waited >= Duration::from_millis(1900), "{waited:?}");
    assert!(waited < Duration::from_secs(4), "{waited:?}");
    server.await.unwrap();
}

#[tokio::test]
async fn it_pings_a_quiet_broker_however_much_it_publishes() {
    let (listener, broker, mut options) = listening(Version::V311).await;
    options.keep_alive = Duration::from_secs(1);
    let server = tokio::spawn(async move {
        let (mut stream, _) = accept(&listener, &packet(0x20, &[0, 0])).await;
        // Publishes at QoS 0, which want no answer; pings, answered.
        let mut pings = 0;
        loop {
            let (first, _) = read(&mut stream).await;
            if first == 0xc0 {
                pings += 1;
                stream.write_all(&[0xd0, 0]).await.unwrap();
            }
            if pings == 3 {
                // Kept open: the client goes on publishing.
                return stream;
            }
        }
    });
    let mut client = lora_mqtt::connect(&broker, &options).await.unwrap();
    // Faster than half the keep-alive, for longer than half as long again.
    let mut every = tokio::time::interval(Duration::from_millis(200));
    let until = tokio::time::Instant::now() + Duration::from_millis(2500);
    loop {
        tokio::select! {
            event = client.next() => panic!("{event:?}"),
            _ = every.tick() => {
                if tokio::time::Instant::now() >= until {
                    break;
                }
                client.publish("busy", b"x", false).unwrap();
            }
        }
    }
    server.await.unwrap();
}

#[tokio::test]
async fn it_can_be_cancelled_while_reading_and_loses_nothing() {
    let (listener, broker, options) = listening(Version::V5).await;
    tokio::spawn(async move {
        let (mut stream, _) = accept(&listener, &packet(0x20, &[0, 0, 0])).await;
        // A byte at a time, slower than the client waits.
        for byte in publish(Version::V5, "slow", Some(1), b"payload") {
            stream.write_all(&[byte]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(read(&mut stream).await, (0x40, vec![0, 1]));
    });
    let mut client = lora_mqtt::connect(&broker, &options).await.unwrap();
    let mut cancelled = 0;
    let event = loop {
        match tokio::time::timeout(Duration::from_millis(2), client.next()).await {
            Ok(event) => break event.unwrap(),
            Err(_) => cancelled += 1,
        }
    };
    assert!(cancelled > 5);
    assert_eq!(event, message("slow", b"payload"));
    let _ = tokio::time::timeout(Duration::from_millis(200), client.next()).await;
}

#[tokio::test]
async fn a_broker_that_goes_away_is_told() {
    let (listener, broker, options) = listening(Version::V5).await;
    tokio::spawn(async move {
        let (mut stream, _) = accept(&listener, &packet(0x20, &[0, 0, 0])).await;
        stream.write_all(&packet(0xe0, &[0x8b, 0])).await.unwrap();
    });
    let mut client = lora_mqtt::connect(&broker, &options).await.unwrap();
    assert_eq!(
        client.next().await.unwrap_err().to_string(),
        "the broker disconnected: server shutting down (0x8b)"
    );

    let (listener, broker, options) = listening(Version::V5).await;
    tokio::spawn(async move {
        let _ = accept(&listener, &packet(0x20, &[0, 0, 0])).await;
    });
    let mut client = lora_mqtt::connect(&broker, &options).await.unwrap();
    assert!(matches!(client.next().await.unwrap_err(), Error::Closed));
}
