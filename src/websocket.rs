// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Óscar García Amor <ogarcia@connectical.com>

//! MQTT over a WebSocket, as many brokers are only reachable through a web
//! server: the little of RFC 6455 a client takes for it.
//!
//! The opening handshake, asking for the `mqtt` subprotocol; then MQTT's bytes
//! in binary frames, masked going out as a client's must be. MQTT is a stream,
//! so frames are not messages here: their payloads are joined in the order
//! they arrive, whatever their boundaries. A ping is answered with a pong; a
//! close ends the connection.

use crate::Error;
use std::hash::{BuildHasher, RandomState};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// The longest answer to the handshake read: a status line and a few headers.
const MAX_ANSWER: usize = 8192;

/// What the server hashes with the client's key to answer it (RFC 6455, 1.3).
const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// The opcodes.
const CONTINUATION: u8 = 0x0;
const TEXT: u8 = 0x1;
const BINARY: u8 = 0x2;
const CLOSE: u8 = 0x8;
const PING: u8 = 0x9;
const PONG: u8 = 0xa;

/// Opens the WebSocket on a stream already connected, and TLS on it if there
/// is to be: asks for `path` on `host`, as the `Host` header says it (with
/// its port when not the scheme's default), for the `mqtt` subprotocol.
///
/// # Errors
///
/// As the stream fails, or the server answers anything but the switch to a
/// WebSocket with the key it was given.
pub async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    host: &str,
    path: &str,
) -> Result<(), Error> {
    let mut random = Random::new();
    let mut nonce = [0u8; 16];
    nonce[..8].copy_from_slice(&random.next().to_le_bytes());
    nonce[8..].copy_from_slice(&random.next().to_le_bytes());
    let key = base64(&nonce);
    let request = format!(
        "GET {path} HTTP/1.1\r\n\
         Host: {host}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {key}\r\n\
         Sec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Protocol: mqtt\r\n\
         \r\n"
    );
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;

    // One byte at a time, so that nothing after the answer's head, the first
    // frame, is taken with it.
    let mut answer = Vec::with_capacity(256);
    while !answer.ends_with(b"\r\n\r\n") {
        if answer.len() >= MAX_ANSWER {
            return Err(Error::WebSocket("an answer too long".into()));
        }
        answer.push(stream.read_u8().await?);
    }
    let answer = String::from_utf8_lossy(&answer);
    let mut lines = answer.lines();
    let status = lines.next().unwrap_or_default();
    if status.split_whitespace().nth(1) != Some("101") {
        return Err(Error::WebSocket(format!("the server answered {status:?}")));
    }
    let expected = accept(&key);
    let accepted = lines
        .filter_map(|line| line.split_once(':'))
        .any(|(name, value)| {
            name.trim().eq_ignore_ascii_case("sec-websocket-accept") && value.trim() == expected
        });
    if !accepted {
        return Err(Error::WebSocket(
            "the server did not answer with the key it was given".into(),
        ));
    }
    Ok(())
}

/// What the server answers a key with.
pub(crate) fn accept(key: &str) -> String {
    base64(&sha1(format!("{key}{GUID}").as_bytes()))
}

/// A frame of the client's, its payload masked.
pub(crate) fn frame(opcode: u8, payload: &[u8], random: &mut Random) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 14);
    out.push(0x80 | opcode);
    match payload.len() {
        len @ 0..=125 => out.push(0x80 | len as u8),
        len @ 126..=0xffff => {
            out.push(0x80 | 126);
            out.extend((len as u16).to_be_bytes());
        }
        len => {
            out.push(0x80 | 127);
            out.extend((len as u64).to_be_bytes());
        }
    }
    let mask = (random.next() as u32).to_be_bytes();
    out.extend(mask);
    out.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
    out
}

/// A binary frame carrying MQTT's bytes.
pub(crate) fn binary(payload: &[u8], random: &mut Random) -> Vec<u8> {
    frame(BINARY, payload, random)
}

/// The close frame, the client leaving.
pub(crate) fn close(random: &mut Random) -> Vec<u8> {
    frame(CLOSE, &1000u16.to_be_bytes(), random)
}

/// The frames the server sends, read as they arrive: a data frame's payload
/// passed on as it comes, however long it is; a control frame's kept until
/// whole.
#[derive(Default)]
pub(crate) struct Frames {
    head: Option<Head>,
    control: Vec<u8>,
}

struct Head {
    opcode: u8,
    left: u64,
    mask: Option<[u8; 4]>,
    at: usize,
}

impl Frames {
    /// Takes what it can from `raw`: data into `data`, and the pongs to send
    /// into `pongs`.
    ///
    /// # Errors
    ///
    /// When the server closes, or sends a frame not allowed or not taken.
    pub(crate) fn read(
        &mut self,
        raw: &mut Vec<u8>,
        data: &mut Vec<u8>,
        pongs: &mut Vec<Vec<u8>>,
    ) -> Result<(), Error> {
        loop {
            let Some(head) = &mut self.head else {
                let Some((head, used)) = parse_head(raw)? else {
                    return Ok(());
                };
                raw.drain(..used);
                self.head = Some(head);
                continue;
            };
            let take = usize::try_from(head.left)
                .unwrap_or(usize::MAX)
                .min(raw.len());
            let control = head.opcode >= CLOSE;
            let to = if control {
                &mut self.control
            } else {
                &mut *data
            };
            to.extend(raw.drain(..take).enumerate().map(|(i, b)| match head.mask {
                Some(mask) => b ^ mask[(head.at + i) % 4],
                None => b,
            }));
            head.at += take;
            head.left -= take as u64;
            if head.left > 0 {
                return Ok(());
            }
            let opcode = head.opcode;
            self.head = None;
            match opcode {
                PING => pongs.push(std::mem::take(&mut self.control)),
                PONG => self.control.clear(),
                CLOSE => {
                    return Err(match self.control.get(..2) {
                        Some(&[high, low]) => Error::Disconnected(format!(
                            "the WebSocket was closed with code {}",
                            u16::from_be_bytes([high, low])
                        )),
                        _ => Error::Closed,
                    });
                }
                _ => {}
            }
        }
    }
}

/// A pong answering a ping's payload.
pub(crate) fn pong(payload: &[u8], random: &mut Random) -> Vec<u8> {
    frame(PONG, payload, random)
}

/// A frame's head, and how many bytes it took, if it has all arrived.
fn parse_head(raw: &[u8]) -> Result<Option<(Head, usize)>, Error> {
    let (Some(&first), Some(&second)) = (raw.first(), raw.get(1)) else {
        return Ok(None);
    };
    let opcode = first & 0x0f;
    match opcode {
        CONTINUATION | BINARY => {}
        TEXT => return Err(Error::Protocol("a text frame, where MQTT is binary")),
        CLOSE | PING | PONG => {
            if first & 0x80 == 0 || second & 0x7f > 125 {
                return Err(Error::Protocol("a control frame not allowed"));
            }
        }
        _ => return Err(Error::Protocol("an unknown WebSocket frame")),
    }
    let mut used = 2;
    let left = match second & 0x7f {
        126 => {
            let Some(bytes) = raw.get(2..4) else {
                return Ok(None);
            };
            used += 2;
            u64::from(u16::from_be_bytes([bytes[0], bytes[1]]))
        }
        127 => {
            let Some(bytes) = raw.get(2..10) else {
                return Ok(None);
            };
            used += 8;
            u64::from_be_bytes(bytes.try_into().expect("eight bytes"))
        }
        len => u64::from(len),
    };
    let mask = if second & 0x80 != 0 {
        let Some(bytes) = raw.get(used..used + 4) else {
            return Ok(None);
        };
        used += 4;
        Some(bytes.try_into().expect("four bytes"))
    } else {
        None
    };
    Ok(Some((
        Head {
            opcode,
            left,
            mask,
            at: 0,
        },
        used,
    )))
}

/// Numbers for the handshake's key and the frames' masks.
///
/// RFC 6455 asks for masks a script in a browser cannot foresee, so that it
/// cannot make a frame look like something else to a proxy on the way. That
/// is no concern for a client that sends only MQTT of its own making; these
/// only need to differ, as the standard requires.
pub(crate) struct Random(u64);

impl Random {
    pub(crate) fn new() -> Self {
        Self(RandomState::new().hash_one(std::time::Instant::now()) | 1)
    }

    /// xorshift64*.
    pub(crate) fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
}

/// Base64, with padding, as the handshake's headers carry it.
fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, &b)| n | u32::from(b) << (16 - 8 * i));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(ALPHABET[(n >> (18 - 6 * i) & 0x3f) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// SHA-1, which the handshake answers with: no security rests on it.
fn sha1(message: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xefcd_ab89,
        0x98ba_dcfe,
        0x1032_5476,
        0xc3d2_e1f0,
    ];
    let mut data = message.to_vec();
    data.push(0x80);
    while data.len() % 64 != 56 {
        data.push(0);
    }
    data.extend(((message.len() as u64) * 8).to_be_bytes());
    for block in data.chunks(64) {
        let mut w = [0u32; 80];
        for (i, word) in block.chunks(4).enumerate() {
            w[i] = u32::from_be_bytes(word.try_into().expect("four bytes"));
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &word) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5a82_7999),
                20..=39 => (b ^ c ^ d, 0x6ed9_eba1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc),
                _ => (b ^ c ^ d, 0xca62_c1d6),
            };
            let t = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }
        for (h, v) in h.iter_mut().zip([a, b, c, d, e]) {
            *h = h.wrapping_add(v);
        }
    }
    let mut out = [0u8; 20];
    for (chunk, h) in out.chunks_mut(4).zip(h) {
        chunk.copy_from_slice(&h.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_handshake_s_answer_as_rfc_6455_works_it_out() {
        // The example in RFC 6455, 1.3.
        let key = "dGhlIHNhbXBsZSBub25jZQ==";
        assert_eq!(accept(key), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
        assert_eq!(base64(b"the sample nonce"), key);
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        // FIPS 180's examples, of one block and of two.
        assert_eq!(
            sha1(b"abc")[..],
            [
                0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e, 0x25, 0x71, 0x78, 0x50,
                0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d
            ]
        );
        assert_eq!(
            sha1(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")[..4],
            [0x84, 0x98, 0x3e, 0x44]
        );
    }

    #[test]
    fn frames_are_masked_going_out_and_read_coming_in() {
        let mut random = Random::new();
        for len in [0, 125, 126, 70_000] {
            let payload: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let mut raw = binary(&payload, &mut random);
            // Byte by byte, as slowly as a network may hand it over.
            let mut frames = Frames::default();
            let (mut data, mut pongs, mut pending) = (Vec::new(), Vec::new(), Vec::new());
            for byte in raw.drain(..) {
                pending.push(byte);
                frames.read(&mut pending, &mut data, &mut pongs).unwrap();
            }
            assert_eq!(data, payload, "{len}");
            assert!(pending.is_empty() && pongs.is_empty());
        }
    }

    #[test]
    fn a_ping_is_answered_and_a_close_ends_it() {
        let mut frames = Frames::default();
        let (mut data, mut pongs) = (Vec::new(), Vec::new());
        // Unmasked, as a server sends: a ping, data split in two frames.
        let mut raw = [&[0x89, 2][..], b"hi", &[0x02, 2], b"ab", &[0x80, 1], b"c"].concat();
        frames.read(&mut raw, &mut data, &mut pongs).unwrap();
        assert_eq!(data, b"abc");
        assert_eq!(pongs, [b"hi".to_vec()]);

        let mut raw = vec![0x88, 2, 0x03, 0xe9];
        assert_eq!(
            frames
                .read(&mut raw, &mut data, &mut pongs)
                .unwrap_err()
                .to_string(),
            "the broker disconnected: the WebSocket was closed with code 1001"
        );
        let mut raw = vec![0x81, 1, b'x'];
        assert!(
            Frames::default()
                .read(&mut raw, &mut data, &mut pongs)
                .is_err()
        );
    }
}
