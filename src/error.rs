// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Óscar García Amor <ogarcia@connectical.com>

//! What can go wrong, in words a log can show as they are.

use std::fmt;
use std::io;

/// Why a connection could not be made, or ended.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The network: resolving, connecting, reading or writing.
    Io(io::Error),
    /// Something took too long: what, in words.
    Timeout(&'static str),
    /// The broker's name is none a TLS certificate can be checked against.
    ServerName(String),
    /// The WebSocket was not opened, and why.
    WebSocket(String),
    /// The broker refused the connection, and why, as its CONNACK says.
    Refused(String),
    /// The broker ended the connection, and why, as its DISCONNECT says.
    Disconnected(String),
    /// The connection ended without a word.
    Closed,
    /// The broker sent what MQTT does not allow, or what this client does not
    /// speak.
    Protocol(&'static str),
    /// A topic MQTT cannot carry: empty, or longer than 65535 bytes.
    Topic,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => e.fmt(f),
            Self::Timeout(what) => write!(f, "timed out {what}"),
            Self::ServerName(name) => write!(f, "{name:?} is not a valid server name for TLS"),
            Self::WebSocket(why) => write!(f, "the WebSocket was not opened: {why}"),
            Self::Refused(why) => write!(f, "the broker refused the connection: {why}"),
            Self::Disconnected(why) => write!(f, "the broker disconnected: {why}"),
            Self::Closed => f.write_str("the connection was closed"),
            Self::Protocol(what) => write!(f, "protocol error: {what}"),
            Self::Topic => f.write_str("a topic must be 1 to 65535 bytes long"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        // A stream that ends in the middle of a read is the connection gone.
        if e.kind() == io::ErrorKind::UnexpectedEof {
            Self::Closed
        } else {
            Self::Io(e)
        }
    }
}
