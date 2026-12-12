//! Connect-and-pipe: each host connection to vsock port `PROXY_PORT` carries
//! one TCP connection, opened from inside the guest to an address of the VPN
//! interface. It runs on the reactor's thread with bounded work per event
//! (one read of at most 64 KiB and one buffer of writes per direction), so
//! bulk transfers cannot delay process control or exit reports for long.
use super::io::File;
use alloc::{boxed::Box, vec::Vec};
use core::net::{IpAddr, Ipv6Addr, SocketAddr};
use rustix::{
    event::epoll::{self, EventData, EventFlags},
    fd::OwnedFd,
    io::Errno,
    net::{self, AddressFamily, SendFlags, Shutdown, SocketFlags, SocketType, sockopt},
};
use ya_vm_agent_protocol::{
    PROXY_IFACE_VPN, PROXY_MAX_CONNECT_TIMEOUT_MS, PROXY_MAX_CONNECTIONS, PROXY_MAX_FRAME,
    PROXY_PORT, PROXY_VERSION, ProxyOpen, ProxyResult,
};

/// Low token bits of proxy sockets; process outputs use 1 and 2.
pub const TAG: u64 = 3;
const LISTENER: u64 = TAG;
const BUFFER: usize = 64 * 1024;
const HEADER_TIMEOUT_MS: u64 = 30_000;
const ACCEPTS_PER_EVENT: usize = 16;

fn token(slot: usize, tcp: bool) -> u64 {
    ((1 + 2 * slot as u64 + u64::from(tcp)) << 2) | TAG
}
pub fn now_ms() -> u64 {
    let now = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    now.tv_sec as u64 * 1000 + now.tv_nsec as u64 / 1_000_000
}

/// Bytes on their way in one direction.
#[derive(Default)]
struct Pipe {
    buf: Option<Box<[u8]>>,
    start: usize,
    end: usize,
    /// The source reached EOF.
    eof: bool,
    /// EOF was passed on to the sink with shutdown(SHUT_WR).
    shut: bool,
}
impl Pipe {
    fn is_empty(&self) -> bool {
        self.start == self.end
    }
    fn wants_read(&self) -> bool {
        !self.eof && self.end < BUFFER
    }
    fn buf(&mut self) -> &mut [u8] {
        self.buf
            .get_or_insert_with(|| vec![0; BUFFER].into_boxed_slice())
    }
    fn push(&mut self, bytes: &[u8]) {
        let end = self.end;
        self.buf()[end..end + bytes.len()].copy_from_slice(bytes);
        self.end += bytes.len();
    }
    /// One read of at most the free space.
    fn fill(&mut self, from: &File) -> Result<(), Errno> {
        if !self.wants_read() {
            return Ok(());
        }
        let end = self.end;
        match rustix::io::read(from, &mut self.buf()[end..]) {
            Ok(0) => self.eof = true,
            Ok(n) => self.end += n,
            Err(Errno::AGAIN | Errno::INTR) => {}
            Err(e) => return Err(e),
        }
        Ok(())
    }
    /// Writes until empty or the sink would block.
    fn flush(&mut self, to: &File) -> Result<(), Errno> {
        while self.start < self.end {
            let (start, end) = (self.start, self.end);
            match net::send(to, &self.buf()[start..end], SendFlags::NOSIGNAL) {
                Ok(0) | Err(Errno::AGAIN) => break,
                Ok(n) => self.start += n,
                Err(Errno::INTR) => {}
                Err(e) => return Err(e),
            }
        }
        if self.is_empty() {
            (self.start, self.end) = (0, 0);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Stage {
    Header,
    Connecting,
    Piping,
    /// Sending `Failed`, then closing.
    Failing,
}

struct Conn {
    vsock: File,
    tcp: Option<File>,
    stage: Stage,
    header: [u8; 4 + PROXY_MAX_FRAME],
    have: usize,
    deadline: Option<u64>,
    /// Host to target.
    up: Pipe,
    /// Target to host; starts with the ProxyResult frame.
    down: Pipe,
    registered: [EventFlags; 2],
}

/// How a connection ends.
enum End {
    /// Both directions finished, or nothing to reset.
    Close,
    /// The host went away first: reset the target (RST).
    ResetTarget,
}

pub struct Proxy {
    listener: File,
    conns: Vec<Option<Conn>>,
}

impl Proxy {
    pub fn listen(poll: &OwnedFd) -> crate::error::Result<Self> {
        let fd = net::socket_with(
            AddressFamily::VSOCK,
            SocketType::STREAM,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )?;
        // Accepted connections inherit the buffer size; see VSOCK_BUFFER.
        super::set_vsock_buffer_size(&fd, super::VSOCK_BUFFER)?;
        net::bind(&fd, &super::vsock_address(u32::MAX, PROXY_PORT))?;
        net::listen(&fd, 16)?;
        epoll::add(poll, &fd, EventData::new_u64(LISTENER), EventFlags::IN)?;
        Ok(Self {
            listener: fd.into(),
            conns: (0..PROXY_MAX_CONNECTIONS).map(|_| None).collect(),
        })
    }

    pub fn next_deadline(&self) -> Option<u64> {
        self.conns.iter().flatten().filter_map(|c| c.deadline).min()
    }

    pub fn expire(&mut self, poll: &OwnedFd, now: u64) {
        for slot in 0..self.conns.len() {
            let Some(conn) = self.conns[slot].as_mut() else {
                continue;
            };
            if conn.deadline.is_some_and(|d| d <= now) {
                conn.deadline = None;
                if conn.stage == Stage::Connecting {
                    conn.fail(Errno::TIMEDOUT.raw_os_error() as u32);
                    self.progress(poll, slot);
                } else {
                    self.finish(slot, End::Close);
                }
            }
        }
    }

    pub fn event(&mut self, poll: &OwnedFd, token: u64) {
        if token == LISTENER {
            return self.accept(poll);
        }
        let slot = (((token >> 2) - 1) / 2) as usize;
        if self.conns.get(slot).is_some_and(Option::is_some) {
            self.progress(poll, slot);
        }
    }

    fn accept(&mut self, poll: &OwnedFd) {
        for _ in 0..ACCEPTS_PER_EVENT {
            let fd = match net::accept_with(
                &self.listener,
                SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            ) {
                Ok(fd) => File::from(fd),
                Err(Errno::AGAIN) => return,
                Err(Errno::INTR | Errno::CONNABORTED) => continue,
                Err(e) => {
                    eprintln!("Proxy accept failed: {e}");
                    return;
                }
            };
            let Some(slot) = self.conns.iter().position(Option::is_none) else {
                // The frame fits an empty socket buffer; the host reads it, then EOF.
                let frame = result_frame(ProxyResult::Failed {
                    errno: Errno::AGAIN.raw_os_error() as u32,
                });
                let _ = net::send(&fd, &frame, SendFlags::NOSIGNAL);
                let _ = net::shutdown(&fd, Shutdown::Both);
                continue;
            };
            self.conns[slot] = Some(Conn {
                vsock: fd,
                tcp: None,
                stage: Stage::Header,
                header: [0; 4 + PROXY_MAX_FRAME],
                have: 0,
                deadline: Some(now_ms() + HEADER_TIMEOUT_MS),
                up: Pipe::default(),
                down: Pipe::default(),
                registered: [EventFlags::empty(); 2],
            });
            self.progress(poll, slot);
        }
    }

    /// Bounded work for one connection, then its epoll interest.
    fn progress(&mut self, poll: &OwnedFd, slot: usize) {
        let conn = self.conns[slot].as_mut().unwrap();
        let end = loop {
            let stage = conn.stage;
            let end = match conn.stage {
                Stage::Header => conn.header(),
                Stage::Connecting => conn.connecting(),
                Stage::Piping => conn.pipe(),
                Stage::Failing => match conn.down.flush(&conn.vsock) {
                    Ok(()) if !conn.down.is_empty() => None,
                    _ => Some(End::Close),
                },
            };
            // After the header, the result can usually be sent at once. A
            // pending connect waits for its event: SO_ERROR is not final yet.
            if end.is_some() || conn.stage == stage || conn.stage == Stage::Connecting {
                break end;
            }
        };
        if let Some(end) = end {
            return self.finish(slot, end);
        }
        if let Err(e) = conn.register(poll, slot) {
            eprintln!("Proxy epoll registration failed: {e}");
            self.finish(slot, End::ResetTarget);
        }
    }

    fn finish(&mut self, slot: usize, end: End) {
        let Some(conn) = self.conns[slot].take() else {
            return;
        };
        if let (End::ResetTarget, Some(tcp)) = (end, &conn.tcp) {
            let _ = sockopt::set_socket_linger(tcp, Some(core::time::Duration::ZERO));
        }
        // Both flags tell OpenVMM to release the connection at once; closing
        // after a half-close alone would leave it to a timeout.
        let _ = net::shutdown(&conn.vsock, Shutdown::Both);
        // Dropping the descriptors removes them from the epoll set.
    }
}

fn result_frame(result: ProxyResult) -> Vec<u8> {
    ya_vm_agent_protocol::proxy_frame(&result).expect("ProxyResult always encodes")
}

impl Conn {
    fn fail(&mut self, errno: u32) {
        self.tcp = None;
        self.stage = Stage::Failing;
        self.deadline = None;
        self.down.push(&result_frame(ProxyResult::Failed { errno }));
    }

    /// Reads exactly the ProxyOpen frame; later bytes stay for the target.
    fn header(&mut self) -> Option<End> {
        loop {
            let want = if self.have < 4 {
                4
            } else {
                4 + want_len(&self.header)
            };
            if self.have == want {
                break;
            }
            match rustix::io::read(&self.vsock, &mut self.header[self.have..want]) {
                Ok(0) => return Some(End::Close),
                Ok(n) => self.have += n,
                Err(Errno::AGAIN) => return None,
                Err(Errno::INTR) => {}
                Err(_) => return Some(End::Close),
            }
            if self.have == 4 && !(1..=PROXY_MAX_FRAME).contains(&want_len(&self.header)) {
                self.fail(Errno::INVAL.raw_os_error() as u32);
                return None;
            }
        }
        let body = &self.header[4..self.have];
        match ya_vm_agent_protocol::decode_proxy::<ProxyOpen>(body) {
            Ok(open) => self.open(&open),
            Err(_) => self.fail(Errno::INVAL.raw_os_error() as u32),
        }
        None
    }

    fn open(&mut self, open: &ProxyOpen) {
        let ip = Ipv6Addr::from(open.addr);
        let ip = ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4);
        let checked = if open.version != PROXY_VERSION {
            Err(Errno::PROTONOSUPPORT)
        } else if open.iface != PROXY_IFACE_VPN || !on_vpn_interface(ip) {
            Err(Errno::ACCESS)
        } else {
            connect(SocketAddr::new(ip, open.port))
        };
        match checked {
            Ok((tcp, pending)) => {
                self.tcp = Some(tcp);
                if pending {
                    let timeout = match open.connect_timeout_ms {
                        0 => PROXY_MAX_CONNECT_TIMEOUT_MS,
                        ms => ms.min(PROXY_MAX_CONNECT_TIMEOUT_MS),
                    };
                    self.stage = Stage::Connecting;
                    self.deadline = Some(now_ms() + u64::from(timeout));
                } else {
                    self.connected();
                }
            }
            Err(e) => self.fail(e.raw_os_error() as u32),
        }
    }

    fn connecting(&mut self) -> Option<End> {
        let tcp = self.tcp.as_ref().unwrap();
        match sockopt::socket_error(tcp) {
            // SO_ERROR is also 0 while the handshake is still in progress.
            Ok(Ok(())) => match net::getpeername(tcp) {
                Ok(_) => self.connected(),
                Err(Errno::NOTCONN) => {}
                Err(e) => self.fail(e.raw_os_error() as u32),
            },
            Ok(Err(e)) | Err(e) => self.fail(e.raw_os_error() as u32),
        }
        None
    }

    fn connected(&mut self) {
        let local_port = net::getsockname(self.tcp.as_ref().unwrap())
            .ok()
            .and_then(|a| SocketAddr::try_from(a).ok())
            .map_or(0, |a| a.port());
        self.stage = Stage::Piping;
        self.deadline = None;
        self.down
            .push(&result_frame(ProxyResult::Connected { local_port }));
    }

    fn pipe(&mut self) -> Option<End> {
        let tcp = self.tcp.as_ref().unwrap();
        // Host to target. A host read error means the host is gone.
        if self.up.fill(&self.vsock).is_err() {
            return Some(End::ResetTarget);
        }
        // EOF from the host is either a half-close or a full close (abort).
        // Only an abort shuts the peer's receive side, which fails a send.
        if self.up.eof
            && !self.down.shut
            && net::send(&self.vsock, &[], SendFlags::NOSIGNAL).is_err()
        {
            return Some(End::ResetTarget);
        }
        if self.up.flush(tcp).is_err() {
            return Some(End::Close);
        }
        if self.up.eof && self.up.is_empty() && !self.up.shut {
            if net::shutdown(tcp, Shutdown::Write).is_err() {
                return Some(End::Close);
            }
            self.up.shut = true;
        }
        // Target to host. A target error is a reset: close the vsock fully.
        if self.down.fill(tcp).is_err() {
            return Some(End::Close);
        }
        if self.down.flush(&self.vsock).is_err() {
            return Some(End::ResetTarget);
        }
        if self.down.eof && self.down.is_empty() && !self.down.shut {
            if net::shutdown(&self.vsock, Shutdown::Write).is_err() {
                return Some(End::ResetTarget);
            }
            self.down.shut = true;
        }
        (self.up.shut && self.down.shut).then_some(End::Close)
    }

    fn interest(&self) -> [EventFlags; 2] {
        let (mut vsock, mut tcp) = (EventFlags::empty(), EventFlags::empty());
        match self.stage {
            Stage::Header => vsock = EventFlags::IN | EventFlags::RDHUP,
            Stage::Connecting => tcp = EventFlags::OUT,
            Stage::Failing => vsock = EventFlags::OUT,
            Stage::Piping => {
                if self.up.eof && !self.down.shut {
                    // Edge-triggered: a later host abort only changes the
                    // socket's state, and level-triggered EPOLLIN would spin.
                    vsock = EventFlags::IN | EventFlags::OUT | EventFlags::RDHUP | EventFlags::ET;
                } else {
                    if self.up.wants_read() {
                        vsock |= EventFlags::IN | EventFlags::RDHUP;
                    }
                    if !self.down.is_empty() {
                        vsock |= EventFlags::OUT;
                    }
                }
                if self.down.wants_read() {
                    tcp |= EventFlags::IN | EventFlags::RDHUP;
                }
                if !self.up.is_empty() {
                    tcp |= EventFlags::OUT;
                }
            }
        }
        [vsock, tcp]
    }

    /// Descriptors with no interest leave the epoll set: EPOLLHUP is
    /// unconditional and would spin on a half-closed socket.
    fn register(&mut self, poll: &OwnedFd, slot: usize) -> rustix::io::Result<()> {
        for (index, flags) in self.interest().into_iter().enumerate() {
            let fd = match index {
                0 => &self.vsock,
                _ => match &self.tcp {
                    Some(tcp) => tcp,
                    None => continue,
                },
            };
            let data = EventData::new_u64(token(slot, index == 1));
            match (self.registered[index].is_empty(), flags.is_empty()) {
                (true, true) => {}
                (true, false) => epoll::add(poll, fd, data, flags)?,
                (false, true) => epoll::delete(poll, fd)?,
                (false, false) if self.registered[index] != flags => {
                    epoll::modify(poll, fd, data, flags)?
                }
                _ => {}
            }
            self.registered[index] = flags;
        }
        Ok(())
    }
}

fn want_len(header: &[u8]) -> usize {
    u32::from_le_bytes(header[..4].try_into().unwrap()) as usize
}

/// Only addresses currently assigned to the VPN interface (eth0) may be
/// targets: never loopback, the INET interface or another host.
fn on_vpn_interface(ip: IpAddr) -> bool {
    match super::network::index("eth0").and_then(super::rtnetlink::addresses) {
        Ok(addresses) => addresses.contains(&ip),
        Err(e) => {
            eprintln!("Proxy cannot list VPN addresses: {e}");
            false
        }
    }
}

fn connect(target: SocketAddr) -> Result<(File, bool), Errno> {
    let family = match target {
        SocketAddr::V4(_) => AddressFamily::INET,
        SocketAddr::V6(_) => AddressFamily::INET6,
    };
    let fd = net::socket_with(
        family,
        SocketType::STREAM,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )?;
    // The agent forwards whatever it reads; do not delay small writes.
    sockopt::set_tcp_nodelay(&fd, true)?;
    match net::connect(&fd, &target) {
        Ok(()) => Ok((fd.into(), false)),
        Err(Errno::INPROGRESS) => Ok((fd.into(), true)),
        Err(e) => Err(e),
    }
}
