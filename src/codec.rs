// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Óscar García Amor <ogarcia@connectical.com>

//! The packets, as MQTT 3.1.1 and MQTT 5 write them: those a client listening
//! sends, and those it is sent.
//!
//! What MQTT 5 adds to them, for a client that asks for nothing, is a block of
//! properties in most, and reason codes where 3.1.1 had return codes.

use crate::{Error, Options, Version};

/// PINGREQ, the client's word that it is there.
pub(crate) const PINGREQ: [u8; 2] = [0xc0, 0];

/// DISCONNECT, the client leaving; in MQTT 5, with the reason left out, a
/// normal one.
pub(crate) const DISCONNECT: [u8; 2] = [0xe0, 0];

/// The packet types, as the high half of a packet's first byte has them.
pub(crate) const CONNACK: u8 = 2;
pub(crate) const PUBLISH: u8 = 3;
pub(crate) const PUBREL: u8 = 6;
pub(crate) const SUBACK: u8 = 9;
pub(crate) const PINGRESP: u8 = 13;
pub(crate) const DISCONNECT_TYPE: u8 = 14;
pub(crate) const AUTH: u8 = 15;

/// The MQTT 5 properties read: the keep-alive the broker sets, and the reason
/// it gives in words.
const SERVER_KEEP_ALIVE: u8 = 0x13;
const REASON_STRING: u8 = 0x1f;
/// The one property sent: the largest packet the client takes.
const MAXIMUM_PACKET_SIZE: u8 = 0x27;

/// A number as MQTT writes a packet's remaining length, seven bits a byte.
pub(crate) fn varint(mut n: usize, out: &mut Vec<u8>) {
    loop {
        let mut byte = (n % 128) as u8;
        n /= 128;
        if n > 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if n == 0 {
            return;
        }
    }
}

/// The number at the start of `buf` and how many bytes it took, or `None` if
/// it has not all arrived.
///
/// # Errors
///
/// When it runs past the four bytes MQTT allows.
pub(crate) fn read_varint(buf: &[u8]) -> Result<Option<(usize, usize)>, Error> {
    let mut n = 0usize;
    for (i, byte) in buf.iter().enumerate() {
        if i == 4 {
            return Err(Error::Protocol("a length longer than four bytes"));
        }
        n |= usize::from(byte & 0x7f) << (7 * i);
        if byte & 0x80 == 0 {
            return Ok(Some((n, i + 1)));
        }
    }
    if buf.len() >= 4 {
        return Err(Error::Protocol("a length longer than four bytes"));
    }
    Ok(None)
}

/// A string, or binary data, as MQTT writes one: its length, then its bytes.
fn string(bytes: &[u8], out: &mut Vec<u8>) {
    out.extend((bytes.len() as u16).to_be_bytes());
    out.extend(bytes);
}

/// Whether MQTT can carry `topic`.
pub(crate) fn valid_topic(topic: &str) -> bool {
    !topic.is_empty() && topic.len() <= usize::from(u16::MAX)
}

/// A packet: its first byte, its length and its body.
fn packet(first: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 5);
    out.push(first);
    varint(body.len(), &mut out);
    out.extend(body);
    out
}

/// CONNECT: a clean session, with the will if there is one, at QoS 0.
pub(crate) fn connect(options: &Options) -> Vec<u8> {
    let mut body = Vec::with_capacity(64);
    string(b"MQTT", &mut body);
    body.push(match options.version {
        Version::V311 => 4,
        Version::V5 => 5,
    });
    let mut flags = 0x02;
    // MQTT 3.1.1 takes a password only with a user.
    let user = options.username.as_deref();
    let password = options
        .password
        .as_deref()
        .filter(|_| user.is_some() || options.version == Version::V5);
    if user.is_some() {
        flags |= 0x80;
    }
    if password.is_some() {
        flags |= 0x40;
    }
    if let Some(will) = &options.will {
        flags |= 0x04 | if will.retain { 0x20 } else { 0 };
    }
    body.push(flags);
    let keep_alive = u16::try_from(options.keep_alive.as_secs()).unwrap_or(u16::MAX);
    body.extend(keep_alive.to_be_bytes());
    if options.version == Version::V5 {
        // So that the broker drops a larger message instead of sending it.
        body.push(5);
        body.push(MAXIMUM_PACKET_SIZE);
        body.extend(options.max_packet.to_be_bytes());
    }
    string(options.client_id.as_bytes(), &mut body);
    if let Some(will) = &options.will {
        if options.version == Version::V5 {
            // No will properties.
            body.push(0);
        }
        string(will.topic.as_bytes(), &mut body);
        string(&will.payload, &mut body);
    }
    if let Some(user) = user {
        string(user.as_bytes(), &mut body);
    }
    if let Some(password) = password {
        string(password.as_bytes(), &mut body);
    }
    packet(0x10, &body)
}

/// SUBSCRIBE to one topic at QoS 0, under packet id `id`.
pub(crate) fn subscribe(version: Version, id: u16, topic: &str) -> Vec<u8> {
    let mut body = Vec::with_capacity(topic.len() + 6);
    body.extend(id.to_be_bytes());
    if version == Version::V5 {
        body.push(0);
    }
    string(topic.as_bytes(), &mut body);
    // QoS 0; and in MQTT 5 the rest of the options as they are by default.
    body.push(0);
    packet(0x82, &body)
}

/// PUBLISH at QoS 0.
pub(crate) fn publish(version: Version, topic: &str, payload: &[u8], retain: bool) -> Vec<u8> {
    let mut body = Vec::with_capacity(topic.len() + payload.len() + 3);
    string(topic.as_bytes(), &mut body);
    if version == Version::V5 {
        body.push(0);
    }
    body.extend(payload);
    packet(0x30 | u8::from(retain), &body)
}

/// An acknowledgement carrying only a packet id: PUBACK for a PUBLISH at QoS 1,
/// PUBREC and then PUBCOMP for one at QoS 2. In MQTT 5, with the reason left
/// out, a success.
pub(crate) fn ack(first: u8, id: u16) -> [u8; 4] {
    let [high, low] = id.to_be_bytes();
    [first, 2, high, low]
}
pub(crate) const PUBACK: u8 = 0x40;
pub(crate) const PUBREC: u8 = 0x50;
pub(crate) const PUBCOMP: u8 = 0x70;

/// A packet read, as much of it as this client cares about.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Packet<'a> {
    ConnAck {
        /// The return code (3.1.1) or reason code (5); 0 is accepted.
        code: u8,
        /// The keep-alive the broker sets, in MQTT 5, if it sets one.
        keep_alive: Option<u16>,
        reason: Option<String>,
    },
    Publish {
        topic: &'a [u8],
        qos: u8,
        id: Option<u16>,
        retain: bool,
        payload: &'a [u8],
    },
    SubAck {
        id: u16,
        codes: &'a [u8],
    },
    PubRel {
        id: u16,
    },
    PingResp,
    Disconnect {
        code: u8,
        reason: Option<String>,
    },
    /// One a listening client has nothing to do with.
    Other,
}

const MALFORMED: Error = Error::Protocol("a malformed packet");

/// Reads a packet from its first byte and its body.
///
/// # Errors
///
/// When it is malformed, or it is AUTH, which this client does not speak.
pub(crate) fn decode(version: Version, first: u8, body: &[u8]) -> Result<Packet<'_>, Error> {
    let u16_at = |at: usize| -> Result<u16, Error> {
        Ok(u16::from_be_bytes([
            *body.get(at).ok_or(MALFORMED)?,
            *body.get(at + 1).ok_or(MALFORMED)?,
        ]))
    };
    let v5 = version == Version::V5;
    Ok(match first >> 4 {
        CONNACK => {
            let code = *body.get(1).ok_or(MALFORMED)?;
            // A broker that does not speak MQTT 5 may answer it in 3.1.1, with
            // no properties.
            let properties = if v5 && body.len() > 2 {
                properties(&body[2..])?
            } else {
                Properties::default()
            };
            Packet::ConnAck {
                code,
                keep_alive: properties.keep_alive,
                reason: properties.reason,
            }
        }
        PUBLISH => {
            let qos = (first >> 1) & 3;
            if qos == 3 {
                return Err(MALFORMED);
            }
            let len = usize::from(u16_at(0)?);
            let topic = body.get(2..2 + len).ok_or(MALFORMED)?;
            let mut at = 2 + len;
            let id = if qos > 0 {
                at += 2;
                Some(u16_at(at - 2)?)
            } else {
                None
            };
            if v5 {
                let (size, used) =
                    read_varint(body.get(at..).ok_or(MALFORMED)?)?.ok_or(MALFORMED)?;
                at += used + size;
            }
            Packet::Publish {
                topic,
                qos,
                id,
                retain: first & 1 == 1,
                payload: body.get(at..).ok_or(MALFORMED)?,
            }
        }
        SUBACK => {
            let id = u16_at(0)?;
            let mut at = 2;
            if v5 {
                let (size, used) =
                    read_varint(body.get(at..).ok_or(MALFORMED)?)?.ok_or(MALFORMED)?;
                at += used + size;
            }
            Packet::SubAck {
                id,
                codes: body.get(at..).ok_or(MALFORMED)?,
            }
        }
        PUBREL => Packet::PubRel { id: u16_at(0)? },
        PINGRESP => Packet::PingResp,
        DISCONNECT_TYPE => {
            let code = body.first().copied().unwrap_or(0);
            let reason = if body.len() > 1 {
                properties(&body[1..])?.reason
            } else {
                None
            };
            Packet::Disconnect { code, reason }
        }
        AUTH => return Err(Error::Protocol("AUTH, which this client does not speak")),
        _ => Packet::Other,
    })
}

/// The MQTT 5 properties read.
#[derive(Default)]
struct Properties {
    keep_alive: Option<u16>,
    reason: Option<String>,
}

/// Reads a block of MQTT 5 properties, its length first.
fn properties(block: &[u8]) -> Result<Properties, Error> {
    let (size, used) = read_varint(block)?.ok_or(MALFORMED)?;
    let block = block.get(used..used + size).ok_or(MALFORMED)?;
    let mut read = Properties::default();
    let mut at = 0;
    while at < block.len() {
        let id = block[at];
        at += 1;
        let rest = &block[at..];
        let two = |at: usize| -> Result<usize, Error> {
            Ok(usize::from(u16::from_be_bytes([
                *rest.get(at).ok_or(MALFORMED)?,
                *rest.get(at + 1).ok_or(MALFORMED)?,
            ])))
        };
        // Each property's size, by its type, as MQTT 5 lists them.
        let len = match id {
            0x01 | 0x17 | 0x19 | 0x24 | 0x25 | 0x28 | 0x29 | 0x2a => 1,
            0x13 | 0x21 | 0x22 | 0x23 => 2,
            0x02 | 0x11 | 0x18 | 0x27 => 4,
            0x0b => read_varint(rest)?.ok_or(MALFORMED)?.1,
            0x03 | 0x08 | 0x09 | 0x12 | 0x15 | 0x16 | 0x1a | 0x1c | 0x1f => 2 + two(0)?,
            0x26 => {
                let key = 2 + two(0)?;
                key + 2 + two(key)?
            }
            _ => return Err(Error::Protocol("an unknown MQTT 5 property")),
        };
        let value = rest.get(..len).ok_or(MALFORMED)?;
        match id {
            SERVER_KEEP_ALIVE => read.keep_alive = Some(u16::from_be_bytes([value[0], value[1]])),
            REASON_STRING => {
                read.reason = Some(String::from_utf8_lossy(&value[2..]).into_owned());
            }
            _ => {}
        }
        at += len;
    }
    Ok(read)
}

/// Why a CONNACK refuses, in words.
pub(crate) fn refusal(version: Version, code: u8, reason: Option<String>) -> String {
    let words = match (version, code) {
        // MQTT 3.1.1's return codes, which a broker that does not speak MQTT
        // 5 may answer it with too.
        (_, 1) => "protocol version not supported",
        (_, 2) => "client identifier rejected",
        (_, 3) => "server unavailable",
        (_, 4) => "bad user name or password",
        (_, 5) => "not authorized",
        (Version::V5, code) => reason_words(code),
        (Version::V311, _) => "unknown return code",
    };
    describe(words, code, reason)
}

/// Why the broker disconnects, in words.
pub(crate) fn disconnection(code: u8, reason: Option<String>) -> String {
    describe(reason_words(code), code, reason)
}

/// Why a SUBACK refuses a subscription, in words.
pub(crate) fn subscription_refusal(version: Version, code: u8) -> String {
    match version {
        Version::V311 => describe("failure", code, None),
        Version::V5 => describe(reason_words(code), code, None),
    }
}

fn describe(words: &str, code: u8, reason: Option<String>) -> String {
    match reason {
        Some(reason) => format!("{words} (0x{code:02x}): {reason}"),
        None => format!("{words} (0x{code:02x})"),
    }
}

/// MQTT 5's reason codes for failures, in words.
fn reason_words(code: u8) -> &'static str {
    match code {
        0x00 => "normal disconnection",
        0x04 => "disconnect with will message",
        0x80 => "unspecified error",
        0x81 => "malformed packet",
        0x82 => "protocol error",
        0x83 => "implementation specific error",
        0x84 => "unsupported protocol version",
        0x85 => "client identifier not valid",
        0x86 => "bad user name or password",
        0x87 => "not authorized",
        0x88 => "server unavailable",
        0x89 => "server busy",
        0x8a => "banned",
        0x8b => "server shutting down",
        0x8c => "bad authentication method",
        0x8d => "keep alive timeout",
        0x8e => "session taken over",
        0x8f => "topic filter invalid",
        0x90 => "topic name invalid",
        0x93 => "receive maximum exceeded",
        0x94 => "topic alias invalid",
        0x95 => "packet too large",
        0x96 => "message rate too high",
        0x97 => "quota exceeded",
        0x98 => "administrative action",
        0x99 => "payload format invalid",
        0x9a => "retain not supported",
        0x9b => "QoS not supported",
        0x9c => "use another server",
        0x9d => "server moved",
        0x9e => "shared subscriptions not supported",
        0x9f => "connection rate exceeded",
        0xa0 => "maximum connect time",
        0xa1 => "subscription identifiers not supported",
        0xa2 => "wildcard subscriptions not supported",
        _ => "unknown reason",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn options(version: Version) -> Options {
        let mut options = Options::new("me");
        options.version = version;
        options.keep_alive = Duration::from_secs(60);
        options
    }

    #[test]
    fn lengths_are_written_and_read_seven_bits_a_byte() {
        for (n, bytes) in [
            (0, vec![0]),
            (127, vec![127]),
            (128, vec![0x80, 1]),
            (16_383, vec![0xff, 0x7f]),
            (268_435_455, vec![0xff, 0xff, 0xff, 0x7f]),
        ] {
            let mut out = Vec::new();
            varint(n, &mut out);
            assert_eq!(out, bytes);
            assert_eq!(read_varint(&bytes).unwrap(), Some((n, bytes.len())));
        }
        assert_eq!(read_varint(&[0x80]).unwrap(), None);
        assert!(read_varint(&[0xff, 0xff, 0xff, 0xff, 1]).is_err());
    }

    #[test]
    fn connect_in_3_1_1_as_the_standard_has_it() {
        let mut options = options(Version::V311);
        options.username = Some("user".into());
        options.password = Some("pw".into());
        let packet = connect(&options);
        assert_eq!(
            packet,
            [
                &[0x10, 24, 0, 4][..],
                b"MQTT",
                &[4, 0xc2, 0, 60, 0, 2],
                b"me",
                &[0, 4],
                b"user",
                &[0, 2],
                b"pw"
            ]
            .concat()
        );
        // No password without a user.
        options.username = None;
        assert_eq!(connect(&options)[9], 0x02);
    }

    #[test]
    fn connect_in_5_says_the_largest_packet_it_takes() {
        let mut options = options(Version::V5);
        options.max_packet = 0x0001_0000;
        let packet = connect(&options);
        assert_eq!(packet[8], 5);
        assert_eq!(&packet[12..18], &[5, 0x27, 0, 1, 0, 0]);
        // A password alone is allowed.
        options.password = Some("pw".into());
        assert_eq!(connect(&options)[9], 0x42);
    }

    #[test]
    fn a_will_goes_after_the_client_id_and_before_the_user() {
        let mut v311 = options(Version::V311);
        v311.username = Some("u".into());
        v311.will = Some(crate::Will::new("s", "off").retained());
        assert_eq!(
            connect(&v311),
            [
                &[0x10, 25, 0, 4][..],
                b"MQTT",
                &[4, 0xa6, 0, 60, 0, 2],
                b"me",
                &[0, 1],
                b"s",
                &[0, 3],
                b"off",
                &[0, 1],
                b"u"
            ]
            .concat()
        );
        // In MQTT 5, its properties, none, before its topic; not retained.
        let mut v5 = options(Version::V5);
        v5.will = Some(crate::Will::new("s", "off"));
        let packet = connect(&v5);
        assert_eq!(packet[9], 0x06);
        assert_eq!(
            &packet[18..],
            &[0, 2, b'm', b'e', 0, 0, 1, b's', 0, 3, b'o', b'f', b'f']
        );
    }

    #[test]
    fn subscribe_and_publish_have_properties_only_in_5() {
        assert_eq!(
            subscribe(Version::V311, 1, "a/#"),
            [0x82, 8, 0, 1, 0, 3, b'a', b'/', b'#', 0]
        );
        assert_eq!(
            subscribe(Version::V5, 1, "a/#"),
            [0x82, 9, 0, 1, 0, 0, 3, b'a', b'/', b'#', 0]
        );
        assert_eq!(
            publish(Version::V311, "t", b"x", true),
            [0x31, 4, 0, 1, b't', b'x']
        );
        assert_eq!(
            publish(Version::V5, "t", b"x", false),
            [0x30, 5, 0, 1, b't', 0, b'x']
        );
    }

    #[test]
    fn a_publish_is_read_with_its_id_and_past_its_properties() {
        let body = [&[0, 3][..], b"a/b", &[0, 7], &[3, 0x23, 0, 1], b"data"].concat();
        assert_eq!(
            decode(Version::V5, 0x33, &body).unwrap(),
            Packet::Publish {
                topic: b"a/b",
                qos: 1,
                id: Some(7),
                retain: true,
                payload: b"data",
            }
        );
        let body = [&[0, 3][..], b"a/b", b"data"].concat();
        assert_eq!(
            decode(Version::V311, 0x30, &body).unwrap(),
            Packet::Publish {
                topic: b"a/b",
                qos: 0,
                id: None,
                retain: false,
                payload: b"data",
            }
        );
        assert!(decode(Version::V311, 0x30, &[0, 9, b'a']).is_err());
        assert!(decode(Version::V311, 0x36, &body).is_err());
    }

    #[test]
    fn a_connack_says_its_code_and_the_broker_s_keep_alive_and_reason() {
        assert_eq!(
            decode(Version::V311, 0x20, &[0, 4]).unwrap(),
            Packet::ConnAck {
                code: 4,
                keep_alive: None,
                reason: None,
            }
        );
        let body = [&[0, 0x87, 11, 0x13, 0, 30, 0x1f, 0, 5][..], b"nope!"].concat();
        assert_eq!(
            decode(Version::V5, 0x20, &body).unwrap(),
            Packet::ConnAck {
                code: 0x87,
                keep_alive: Some(30),
                reason: Some("nope!".into()),
            }
        );
        // MQTT 5 asked, 3.1.1 answered.
        assert_eq!(
            decode(Version::V5, 0x20, &[0, 1]).unwrap(),
            Packet::ConnAck {
                code: 1,
                keep_alive: None,
                reason: None,
            }
        );
        // Properties it skips, of every size.
        let body = [
            &[
                0, 0, 20, 0x24, 1, 0x21, 0, 10, 0x27, 0, 0, 1, 0, 0x0b, 0x80, 1,
            ][..],
            &[0x26, 0, 1, b'k', 0, 1, b'v'],
        ]
        .concat();
        assert!(matches!(
            decode(Version::V5, 0x20, &body).unwrap(),
            Packet::ConnAck { code: 0, .. }
        ));
    }

    #[test]
    fn refusals_are_told_in_words() {
        assert_eq!(
            refusal(Version::V311, 4, None),
            "bad user name or password (0x04)"
        );
        assert_eq!(
            refusal(Version::V5, 0x86, Some("try again".into())),
            "bad user name or password (0x86): try again"
        );
        assert_eq!(
            refusal(Version::V5, 1, None),
            "protocol version not supported (0x01)"
        );
        assert_eq!(disconnection(0x8b, None), "server shutting down (0x8b)");
        assert_eq!(
            subscription_refusal(Version::V5, 0x87),
            "not authorized (0x87)"
        );
    }

    #[test]
    fn the_rest_is_read_too() {
        assert_eq!(
            decode(Version::V5, 0x90, &[0, 1, 0, 0x80]).unwrap(),
            Packet::SubAck {
                id: 1,
                codes: &[0x80]
            }
        );
        assert_eq!(
            decode(Version::V311, 0x90, &[0, 1, 0]).unwrap(),
            Packet::SubAck { id: 1, codes: &[0] }
        );
        assert_eq!(
            decode(Version::V5, 0x62, &[0, 9]).unwrap(),
            Packet::PubRel { id: 9 }
        );
        assert_eq!(decode(Version::V5, 0xd0, &[]).unwrap(), Packet::PingResp);
        assert_eq!(
            decode(Version::V5, 0xe0, &[0x8b, 0]).unwrap(),
            Packet::Disconnect {
                code: 0x8b,
                reason: None
            }
        );
        assert!(decode(Version::V5, 0xf0, &[]).is_err());
        assert_eq!(ack(PUBACK, 0x0102), [0x40, 2, 1, 2]);
    }
}
