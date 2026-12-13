//! Shared, versioned protocol for the host runtime and Linux guest agent.
#![no_std]
extern crate alloc;
#[cfg(feature = "std")]
extern crate std;
use alloc::{string::String, vec::Vec};
pub use postcard::Error as CodecError;
use serde::{Deserialize, Serialize};

// Version 3 adds `Network::mtu`. Postcard fields are positional, so older
// peers cannot decode it; READY rejects the mismatch.
pub const VERSION: u16 = 3;
pub const VSOCK_PORT: u32 = 1024;
pub const MAX_FRAME: usize = 1024 * 1024;
pub const OUTPUT_CHUNK: usize = 64 * 1024;
const CRC: crc::Crc<u32> = crc::Crc::<u32>::new(&crc::CRC_32_ISCSI);

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum Message {
    Ready {
        version: u16,
    },
    Request {
        id: u64,
        command: Command,
    },
    Response {
        id: u64,
        result: Result<Value, AgentError>,
    },
    Event(Event),
    /// Host confirms output and the terminal status have entered the client queue.
    ExitAck {
        id: u64,
    },
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum Command {
    Run(Run),
    Kill {
        id: u64,
    },
    Mount {
        tag: String,
        path: Vec<u8>,
    },
    QueryOutput {
        id: u64,
        fd: u8,
        offset: u64,
        len: u64,
    },
    Network(Network),
    Hosts {
        entries: Vec<(String, String)>,
    },
    Quit,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Run {
    pub bin: Vec<u8>,
    pub argv: Vec<Vec<u8>>,
    pub env: Option<Vec<Vec<u8>>>,
    pub uid: u32,
    pub gid: u32,
    pub fds: [Option<Redirect>; 3],
    pub cwd: Option<Vec<u8>>,
    pub entrypoint: bool,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum Redirect {
    File(Vec<u8>),
    Pipe { capacity: u64, cyclic: bool },
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Network {
    pub iface: u16,
    pub addr: Option<String>,
    pub mask: Option<String>,
    pub gateway: Option<String>,
    pub if_addr: Option<String>,
    /// Interface MTU chosen by the host; `None` keeps the current value.
    pub mtu: Option<u32>,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum Value {
    Ok,
    Id(u64),
    Bytes(Vec<u8>),
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentError {
    pub errno: u32,
    pub message: String,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum Event {
    OutputAvailable { id: u64, fd: u32 },
    ProcessDied { id: u64, reason: ExitReason },
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExitReason {
    pub status: u8,
    pub type_: ExitType,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum ExitType {
    Exited,
    Killed,
    Dumped,
}

pub fn encode(message: &Message) -> Result<Vec<u8>, postcard::Error> {
    postcard::to_allocvec_crc32(message, CRC.digest())
}

pub fn decode(bytes: &[u8]) -> Result<Message, postcard::Error> {
    postcard::from_bytes_crc32(bytes, CRC.digest())
}

/// Connect-and-pipe: the host opens one vsock connection to this port per TCP
/// connection, sends [`ProxyOpen`], reads [`ProxyResult`], then both sides
/// exchange bytes. [`ProxyOpen`] and [`ProxyResult`] use the control
/// channel's framing; yagna implements them from the bytes pinned in the
/// tests below.
///
/// Host to guest, everything (`ProxyOpen` included) goes in chunks: a
/// little-endian u32 length, then that many bytes. An empty chunk is the
/// host's FIN. The end of the vsock stream before it, or before the guest
/// has shut down its sending side, is an abort: the agent resets the target.
/// Guest to host the bytes are raw: shutdown(SHUT_WR) is the target's FIN,
/// shutting down both ways its reset. The vsock SHUTDOWN flags thus never
/// have to tell a host FIN from a host abort.
pub const PROXY_PORT: u32 = 1025;
pub const PROXY_VERSION: u16 = 1;
/// Largest ProxyOpen frame body (postcard and CRC) the agent accepts.
pub const PROXY_MAX_FRAME: usize = 64;
pub const PROXY_MAX_CONNECT_TIMEOUT_MS: u32 = 30_000;
pub const PROXY_MAX_CONNECTIONS: usize = 64;
/// `iface` of the VPN interface, as in [`Network::iface`].
pub const PROXY_IFACE_VPN: u16 = 0;

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq, Clone)]
pub struct ProxyOpen {
    pub version: u16,
    pub iface: u16,
    /// IPv6, or IPv4 mapped as ::ffff:a.b.c.d.
    pub addr: [u8; 16],
    pub port: u16,
    /// 0 or more than 30 s means 30 s.
    pub connect_timeout_ms: u32,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq, Clone, Copy)]
pub enum ProxyResult {
    Connected { local_port: u16 },
    Failed { errno: u32 },
}

/// A complete proxy frame: little-endian u32 length, postcard, CRC-32C.
pub fn proxy_frame<T: Serialize>(value: &T) -> Result<Vec<u8>, postcard::Error> {
    let body = postcard::to_allocvec_crc32(value, CRC.digest())?;
    let mut frame = Vec::with_capacity(body.len() + 4);
    frame.extend_from_slice(&(body.len() as u32).to_le_bytes());
    frame.extend_from_slice(&body);
    Ok(frame)
}

/// Decodes a proxy frame body (without the length prefix); trailing bytes are rejected.
pub fn decode_proxy<'a, T: Deserialize<'a>>(body: &'a [u8]) -> Result<T, postcard::Error> {
    match postcard::take_from_bytes_crc32(body, CRC.digest())? {
        (value, []) => Ok(value),
        _ => Err(postcard::Error::DeserializeBadEncoding),
    }
}

#[derive(Debug, Clone, Copy)]
pub struct FrameSizeError;
impl core::fmt::Display for FrameSizeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("agent frame exceeds size limit")
    }
}
impl core::error::Error for FrameSizeError {}
#[cfg(feature = "std")]
impl From<FrameSizeError> for std::io::Error {
    fn from(error: FrameSizeError) -> Self {
        Self::new(std::io::ErrorKind::InvalidData, error)
    }
}
pub fn frame_len(bytes: [u8; 4]) -> Result<usize, FrameSizeError> {
    let len = u32::from_le_bytes(bytes) as usize;
    if !(4..=MAX_FRAME).contains(&len) {
        return Err(FrameSizeError);
    }
    Ok(len)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn crc_rejects_a_corrupted_command() {
        let mut frame = encode(&Message::Request {
            id: 42,
            command: Command::Quit,
        })
        .unwrap();
        assert!(matches!(
            decode(&frame).unwrap(),
            Message::Request { id: 42, .. }
        ));
        frame[1] ^= 1;
        assert!(decode(&frame).is_err());
    }
    #[test]
    fn network_mtu_round_trips_when_present_or_absent() {
        for mtu in [None, Some(1220), Some(65266)] {
            let message = Message::Request {
                id: 7,
                command: Command::Network(Network {
                    iface: 1,
                    addr: None,
                    mask: Some("24".into()),
                    gateway: None,
                    if_addr: Some("10.0.0.2".into()),
                    mtu,
                }),
            };
            assert_eq!(decode(&encode(&message).unwrap()).unwrap(), message);
        }
    }
    /// The worked examples of docs/vpn-connect-wire.md; yagna implements them.
    #[test]
    fn proxy_frames_match_the_wire_document() {
        let hex = |bytes: &[u8]| {
            bytes
                .iter()
                .map(|b| alloc::format!("{b:02x}"))
                .collect::<String>()
        };
        let open = ProxyOpen {
            version: PROXY_VERSION,
            iface: PROXY_IFACE_VPN,
            addr: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 71, 0, 2],
            port: 8080,
            connect_timeout_ms: 5000,
        };
        // The worked examples in WIRE.md.
        let frame = proxy_frame(&open).unwrap();
        assert_eq!(
            hex(&frame),
            "1a000000010000000000000000000000ffff0a470002903f8827947b5323"
        );
        assert_eq!(decode_proxy::<ProxyOpen>(&frame[4..]).unwrap(), open);
        for (result, expected) in [
            (
                ProxyResult::Connected { local_port: 40000 },
                "0800000000c0b80268e787c3",
            ),
            (ProxyResult::Failed { errno: 13 }, "06000000010d76a3eb5d"),
        ] {
            let frame = proxy_frame(&result).unwrap();
            assert_eq!(hex(&frame), expected);
            assert_eq!(decode_proxy::<ProxyResult>(&frame[4..]).unwrap(), result);
        }
        let mut frame = proxy_frame(&open).unwrap();
        frame.push(0);
        assert!(decode_proxy::<ProxyOpen>(&frame[4..]).is_err());
    }
    #[test]
    fn frame_limit_rejects_length_before_allocation() {
        assert!(frame_len(0u32.to_le_bytes()).is_err());
        assert!(frame_len(u32::MAX.to_le_bytes()).is_err());
        assert_eq!(frame_len(128u32.to_le_bytes()).unwrap(), 128);
    }
}
