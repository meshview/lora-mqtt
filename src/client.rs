// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Óscar García Amor <ogarcia@connectical.com>

//! The client: one connection to the broker, kept alive while it is read.

use crate::codec::{self, Packet};
use crate::websocket::{self, Frames, Random};
use crate::{Error, Options, Version};
use std::collections::HashMap;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::time::Instant;

/// A stream the client can speak over, whatever is under it.
pub(crate) trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// How much is read off the network at a time, at most.
const READ_CHUNK: usize = 16 * 1024;

/// How long the broker gets to hear that the client is leaving.
const DISCONNECT_GRACE: Duration = Duration::from_secs(1);

/// A message the broker sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub topic: String,
    pub payload: Vec<u8>,
    /// Whether the broker kept it, and sends it now on subscribing: not news.
    pub retain: bool,
}

/// What the broker said that the client is told of.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Event {
    /// A message on a topic subscribed to.
    Message(Message),
    /// A subscription the broker refused, and why.
    Refused { topic: String, reason: String },
}

/// A connection to a broker, accepted.
///
/// Nothing happens unless [`Client::next`] is called: it reads what the broker
/// sends, writes what there is to write (subscriptions, acknowledgements) and
/// keeps the connection alive. Call it again and again, as long as the
/// connection is wanted.
pub struct Client {
    reader: ReadHalf<Box<dyn Io>>,
    writer: WriteHalf<Box<dyn Io>>,
    version: Version,
    keep_alive: Duration,
    max_packet: usize,
    /// The WebSocket's frames, when over one, and the numbers that mask them.
    websocket: Option<(Frames, Random)>,
    /// What was read and is not yet out of its WebSocket frames.
    raw: Vec<u8>,
    /// How the WebSocket ended, kept until the packets read before the end
    /// are taken: a broker's DISCONNECT, with its reason, comes just before
    /// the close, often in the same read.
    ended: Option<Error>,
    /// MQTT's bytes, read and not yet made into packets.
    mqtt: Vec<u8>,
    /// What is left of a packet too large, to be skipped.
    skip: usize,
    /// What is to be written.
    out: Vec<u8>,
    unflushed: bool,
    sent_at: Instant,
    heard_at: Instant,
    /// When the last ping went, so that a quiet broker is pinged once, not
    /// over and over, while it is waited for.
    pinged_at: Instant,
    connected: bool,
    last_id: u16,
    /// The subscriptions not yet answered, by packet id.
    subscribing: HashMap<u16, String>,
}

impl Client {
    /// Connects over a stream already open: sends CONNECT and waits for the
    /// broker's CONNACK, for at most `options.connect_timeout`.
    ///
    /// # Errors
    ///
    /// As the stream fails, the broker says nothing in time, or it refuses.
    pub async fn start<S>(stream: S, options: &Options) -> Result<Self, Error>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::start_boxed(Box::new(stream), false, options).await
    }

    /// [`Client::start`], over a stream on which the WebSocket has been
    /// opened, by [`websocket::handshake`](crate::websocket::handshake).
    ///
    /// # Errors
    ///
    /// As [`Client::start`].
    pub async fn start_websocket<S>(stream: S, options: &Options) -> Result<Self, Error>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::start_boxed(Box::new(stream), true, options).await
    }

    pub(crate) async fn start_boxed(
        stream: Box<dyn Io>,
        websocket: bool,
        options: &Options,
    ) -> Result<Self, Error> {
        let (reader, writer) = tokio::io::split(stream);
        let now = Instant::now();
        let mut client = Self {
            reader,
            writer,
            version: options.version,
            keep_alive: options.keep_alive,
            max_packet: usize::try_from(options.max_packet).unwrap_or(usize::MAX),
            websocket: websocket.then(|| (Frames::default(), Random::new())),
            raw: Vec::new(),
            ended: None,
            mqtt: Vec::new(),
            skip: 0,
            out: Vec::new(),
            unflushed: false,
            sent_at: now,
            heard_at: now,
            pinged_at: now,
            connected: false,
            last_id: 0,
            subscribing: HashMap::new(),
        };
        client.queue(&codec::connect(options));
        let (first, body) = tokio::time::timeout(options.connect_timeout, client.packet())
            .await
            .map_err(|_| Error::Timeout("waiting for the broker to accept the connection"))??;
        match codec::decode(client.version, first, &body)? {
            Packet::ConnAck {
                code: 0,
                keep_alive,
                ..
            } => {
                // In MQTT 5, the broker's word on it is the last.
                if let Some(seconds) = keep_alive {
                    client.keep_alive = Duration::from_secs(u64::from(seconds));
                }
            }
            Packet::ConnAck { code, reason, .. } => {
                return Err(Error::Refused(codec::refusal(client.version, code, reason)));
            }
            _ => return Err(Error::Protocol("the broker did not answer CONNECT first")),
        }
        client.connected = true;
        client.heard_at = Instant::now();
        Ok(client)
    }

    /// The version of MQTT spoken.
    #[must_use]
    pub fn version(&self) -> Version {
        self.version
    }

    /// The keep-alive in force: the one asked for, or in MQTT 5 the one the
    /// broker set.
    #[must_use]
    pub fn keep_alive(&self) -> Duration {
        self.keep_alive
    }

    /// Subscribes to `topic` at QoS 0. It is sent on the next call to
    /// [`Client::next`], or to [`Client::flush`]; if the broker refuses it,
    /// `next` says so.
    ///
    /// # Errors
    ///
    /// When MQTT cannot carry the topic.
    pub fn subscribe(&mut self, topic: &str) -> Result<(), Error> {
        if !codec::valid_topic(topic) {
            return Err(Error::Topic);
        }
        self.last_id = self.last_id.checked_add(1).unwrap_or(1);
        self.subscribing.insert(self.last_id, topic.to_owned());
        let packet = codec::subscribe(self.version, self.last_id, topic);
        self.queue(&packet);
        Ok(())
    }

    /// Publishes `payload` on `topic` at QoS 0, retained or not. It is sent
    /// on the next call to [`Client::next`], or to [`Client::flush`].
    ///
    /// # Errors
    ///
    /// When MQTT cannot carry the topic.
    pub fn publish(&mut self, topic: &str, payload: &[u8], retain: bool) -> Result<(), Error> {
        if !codec::valid_topic(topic) {
            return Err(Error::Topic);
        }
        let packet = codec::publish(self.version, topic, payload, retain);
        self.queue(&packet);
        Ok(())
    }

    /// Writes all there is to write, now.
    ///
    /// Unlike [`Client::next`], it is not to be cancelled: what is left half
    /// written would break the connection.
    ///
    /// # Errors
    ///
    /// As writing fails.
    pub async fn flush(&mut self) -> Result<(), Error> {
        self.writer.write_all(&self.out).await?;
        self.out.clear();
        self.writer.flush().await?;
        self.unflushed = false;
        Ok(())
    }

    /// The next thing the broker says, keeping the connection alive while
    /// waiting for it and writing what there is to write.
    ///
    /// It can be cancelled, as in a `select!`, at any point, and called again:
    /// nothing read or to be written is lost.
    ///
    /// # Errors
    ///
    /// When the connection is lost, the broker goes silent for half as long
    /// again as its keep-alive (it is pinged meanwhile, however much is
    /// published), or it disconnects. The client is of no more
    /// use then: connect again.
    pub async fn next(&mut self) -> Result<Event, Error> {
        loop {
            let (first, body) = self.packet().await?;
            match codec::decode(self.version, first, &body)? {
                Packet::Publish {
                    topic,
                    qos,
                    id,
                    retain,
                    payload,
                } => {
                    match (qos, id) {
                        (1, Some(id)) => self.queue(&codec::ack(codec::PUBACK, id)),
                        (2, Some(id)) => self.queue(&codec::ack(codec::PUBREC, id)),
                        _ => {}
                    }
                    // A topic that is not text is none a mesh publishes to.
                    let Ok(topic) = std::str::from_utf8(topic) else {
                        continue;
                    };
                    return Ok(Event::Message(Message {
                        topic: topic.to_owned(),
                        payload: payload.to_vec(),
                        retain,
                    }));
                }
                Packet::SubAck { id, codes } => {
                    let Some(topic) = self.subscribing.remove(&id) else {
                        continue;
                    };
                    if let Some(&code) = codes.first().filter(|&&code| code >= 0x80) {
                        return Ok(Event::Refused {
                            topic,
                            reason: codec::subscription_refusal(self.version, code),
                        });
                    }
                }
                Packet::PubRel { id } => self.queue(&codec::ack(codec::PUBCOMP, id)),
                Packet::Disconnect { code, reason } => {
                    return Err(Error::Disconnected(codec::disconnection(code, reason)));
                }
                Packet::ConnAck { .. } => return Err(Error::Protocol("a second CONNACK")),
                Packet::PingResp | Packet::Other => {}
            }
        }
    }

    /// Tells the broker the client is leaving, and closes the connection,
    /// giving it a second at most.
    pub async fn disconnect(mut self) {
        self.queue(&codec::DISCONNECT);
        if let Some((_, random)) = &mut self.websocket {
            self.out.extend(websocket::close(random));
        }
        let _ = tokio::time::timeout(DISCONNECT_GRACE, async {
            self.flush().await?;
            self.writer.shutdown().await?;
            Ok::<_, Error>(())
        })
        .await;
    }

    /// Puts a packet to be written, in a frame of its own over a WebSocket.
    fn queue(&mut self, packet: &[u8]) {
        match &mut self.websocket {
            Some((_, random)) => self.out.extend(websocket::binary(packet, random)),
            None => self.out.extend(packet),
        }
        self.sent_at = Instant::now();
    }

    /// The next packet read, whole: its first byte and its body. Meanwhile,
    /// writes what there is to write, and pings when it is time.
    async fn packet(&mut self) -> Result<(u8, Vec<u8>), Error> {
        loop {
            if let Some(packet) = self.take_packet()? {
                return Ok(packet);
            }
            if let Some(error) = self.ended.take() {
                return Err(error);
            }
            let deadline = if self.connected && !self.keep_alive.is_zero() {
                // A ping halfway through the keep-alive, so that the broker
                // hears from the client in time even if it is slow to; and the
                // broker given up for gone if silent half as long again as it.
                // A client that publishes all the time hears nothing back at
                // QoS 0, so it pings too when the broker has said nothing for
                // that long, and no ping went since: its answer says the
                // broker is there.
                let quiet = self.heard_at.max(self.pinged_at);
                let ping_at = self.sent_at.min(quiet) + self.keep_alive / 2;
                let silent_at = self.heard_at + self.keep_alive * 3 / 2;
                let now = Instant::now();
                if now >= silent_at {
                    return Err(Error::Timeout("waiting for the broker, silent too long"));
                }
                if now >= ping_at {
                    self.queue(&codec::PINGREQ);
                    self.pinged_at = now;
                    continue;
                }
                Some(ping_at.min(silent_at))
            } else {
                None
            };
            let target = if self.websocket.is_some() {
                &mut self.raw
            } else {
                &mut self.mqtt
            };
            target.reserve(READ_CHUNK);
            tokio::select! {
                read = self.reader.read_buf(target) => {
                    if read? == 0 {
                        return Err(Error::Closed);
                    }
                    self.heard_at = Instant::now();
                    if let Some((frames, random)) = &mut self.websocket {
                        let mut pongs = Vec::new();
                        let read = frames.read(&mut self.raw, &mut self.mqtt, &mut pongs);
                        for payload in pongs {
                            self.out.extend(websocket::pong(&payload, random));
                        }
                        self.ended = read.err();
                    }
                }
                pushed = push(&mut self.writer, &self.out), if !self.out.is_empty() || self.unflushed => {
                    match pushed? {
                        Some(0) => return Err(Error::Closed),
                        Some(written) => {
                            self.out.drain(..written);
                            self.unflushed = true;
                        }
                        None => self.unflushed = false,
                    }
                }
                () = sleep_until(deadline), if deadline.is_some() => {}
            }
        }
    }

    /// A whole packet out of what has been read, if there is one; skipping
    /// any larger than the client takes.
    fn take_packet(&mut self) -> Result<Option<(u8, Vec<u8>)>, Error> {
        loop {
            if self.skip > 0 {
                let skipped = self.skip.min(self.mqtt.len());
                self.mqtt.drain(..skipped);
                self.skip -= skipped;
                if self.skip > 0 {
                    return Ok(None);
                }
            }
            let Some(rest) = self.mqtt.get(1..) else {
                return Ok(None);
            };
            let Some((size, used)) = codec::read_varint(rest)? else {
                return Ok(None);
            };
            let start = 1 + used;
            if size > self.max_packet {
                self.mqtt.drain(..start);
                self.skip = size;
                continue;
            }
            if self.mqtt.len() < start + size {
                return Ok(None);
            }
            let first = self.mqtt[0];
            let body = self.mqtt[start..start + size].to_vec();
            self.mqtt.drain(..start + size);
            return Ok(Some((first, body)));
        }
    }
}

/// Writes what it can of `out`, or with nothing left to write, flushes what
/// was: how many bytes it wrote, or `None` when it flushed.
async fn push(writer: &mut WriteHalf<Box<dyn Io>>, out: &[u8]) -> std::io::Result<Option<usize>> {
    if out.is_empty() {
        writer.flush().await?;
        Ok(None)
    } else {
        writer.write(out).await.map(Some)
    }
}

async fn sleep_until(deadline: Option<Instant>) {
    if let Some(deadline) = deadline {
        tokio::time::sleep_until(deadline).await;
    }
}
