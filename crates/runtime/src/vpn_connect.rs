//! `CreateNetwork(VPN_CONNECT)`: a Unix socket whose connections are relayed
//! to the guest agent's connect-and-pipe port through OpenVMM's hybrid vsock
//! (`CONNECT <port>\n` on the VM's base socket).
//!
//! The client sends `ProxyOpen`, reads `ProxyResult`, then both sides send
//! raw bytes. `shutdown(SHUT_WR)` on the client's socket is its FIN; closing
//! it before reading EOF is an abort. Toward the agent the relay sends the
//! client's bytes in chunks ([`PROXY_PORT`]) and the FIN as an empty chunk.
//! To abort it ends the stream without one, and closes the vsock only once
//! the guest's side has ended too ([`linger`]): the guest then learns of an
//! abort from the stream itself, not from vsock SHUTDOWN flags, which OpenVMM
//! derives from a cached poll. Guest to client the bytes stay raw: the guest's
//! FIN becomes `shutdown(SHUT_WR)` of the client's socket, a guest that shuts
//! down both ways (the target reset) a full close of it.
use crate::socket_dir::SocketDir;
use futures::io::{AsyncReadExt, AsyncWriteExt};
use pal_async::{
    DefaultDriver, DefaultPool,
    interest::{InterestSlot, PollEvents},
    socket::{PollReady, PolledSocket},
};
use std::{
    future::poll_fn,
    io::{self, Read, Write},
    net::Shutdown,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
};
use unix_socket::{UnixListener, UnixStream};
use ya_vm_agent_protocol::{PROXY_PORT, ProxyResult};

/// `NetworkInterface::VPN_CONNECT` in yagna's runtime API. The API crate
/// that ya-runtime-sdk pulls in predates the value; the field is a plain i32.
pub const VPN_CONNECT: i32 = 2;
/// Relays open at once, lingering ones included; more are refused with
/// EAGAIN, like the agent's 64. A relay lingers only while its agent
/// connection is open, so lingering and live relays share the agent's 64.
const MAX_RELAYS: usize = 128;
const BUFFER: usize = 64 * 1024;
/// Length prefix of a chunk toward the agent.
const CHUNK_HEADER: usize = 4;
/// Work per wakeup before a busy relay yields to other tasks.
const ROUNDS: usize = 16;

/// OpenVMM's hybrid vsock socket in the VM's [`SocketDir`]. OpenVMM sends the
/// guest's connections to host port P to `vsock_P`, so no other socket there
/// may be named like that.
const BASE: &str = "vsock";
const CONNECT: &str = "vpn-connect";

/// The VM's socket directory with the hybrid vsock socket, which
/// host-initiated connections need while the VM runs, and the VPN_CONNECT
/// listener once requested. Dropping it stops accepting and removes the
/// directory with all sockets in it.
pub struct GuestVsock {
    base: PathBuf,
    listener: Option<(PathBuf, tokio::task::JoinHandle<()>)>,
    dir: SocketDir,
}

impl GuestVsock {
    pub fn new(dir: SocketDir) -> Self {
        Self {
            base: dir.join(BASE),
            listener: None,
            dir,
        }
    }

    pub fn base(&self) -> &Path {
        &self.base
    }

    /// Where OpenVMM sends the guest's connections to host port `port`.
    pub fn guest_port(&self, port: u32) -> PathBuf {
        self.dir.join(&format!("{BASE}_{port}"))
    }

    /// The VPN_CONNECT socket path; the listener starts on the first call.
    pub fn connect_endpoint(&mut self) -> io::Result<PathBuf> {
        if let Some((path, _)) = &self.listener {
            return Ok(path.clone());
        }
        let path = self.dir.join(CONNECT);
        let listener = UnixListener::bind(&path)?;
        // The directory already keeps other users out; this is a second layer.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        }
        let driver = DefaultPool::spawn_on_thread("vpn-connect").1;
        let listener = PolledSocket::new(&driver, listener)?;
        let task = tokio::spawn(accept(listener, self.base.clone(), driver));
        log::info!("VPN connect socket: {}", path.display());
        self.listener = Some((path.clone(), task));
        Ok(path)
    }
}

impl Drop for GuestVsock {
    fn drop(&mut self) {
        if let Some((_, task)) = self.listener.take() {
            task.abort();
        }
        // `dir` is dropped next and removes the sockets.
    }
}

async fn accept(mut listener: PolledSocket<UnixListener>, base: PathBuf, driver: DefaultDriver) {
    let active = Arc::new(AtomicUsize::new(0));
    loop {
        let client = match listener.accept().await {
            Ok((client, _)) => client,
            Err(error) => {
                log::warn!("VPN connect accept failed: {error}");
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                continue;
            }
        };
        if active.fetch_add(1, Ordering::AcqRel) >= MAX_RELAYS {
            active.fetch_sub(1, Ordering::AcqRel);
            let frame = ya_vm_agent_protocol::proxy_frame(&ProxyResult::Failed {
                errno: libc::EAGAIN as u32,
            })
            .expect("ProxyResult encodes");
            // A fresh socket's buffer takes these few bytes without blocking.
            let _ = (&client).write(&frame);
            continue;
        }
        let (active, base, driver) = (active.clone(), base.clone(), driver.clone());
        tokio::spawn(async move {
            if let Err(error) = relay(client, &base, &driver).await {
                log::debug!("VPN connect relay ended: {error}");
            }
            active.fetch_sub(1, Ordering::AcqRel);
        });
    }
}

async fn relay(client: UnixStream, base: &Path, driver: &DefaultDriver) -> io::Result<()> {
    let client = PolledSocket::new(driver, client)?;
    let mut vsock = PolledSocket::connect_unix(driver, base).await?;
    vsock
        .write_all(format!("CONNECT {PROXY_PORT}\n").as_bytes())
        .await?;
    // Read the reply byte by byte: the agent's bytes follow it directly.
    let mut line = Vec::new();
    while line.last() != Some(&b'\n') {
        let mut byte = [0];
        if vsock.read(&mut byte).await? == 0 || line.len() > 64 {
            // The client sees EOF before a ProxyResult: proxy unavailable.
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "guest agent did not accept the vsock connection",
            ));
        }
        line.push(byte[0]);
    }
    if !line.starts_with(b"OK ") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected hybrid vsock reply",
        ));
    }
    let mut relay = Relay {
        client,
        vsock,
        up: Pipe::default(),
        down: Pipe::default(),
        fin_queued: false,
        guest_reset: false,
    };
    poll_fn(|cx| relay.poll(cx)).await;
    if !relay.down.eof {
        // An abort: the client goes now, the vsock once OpenVMM is done.
        drop(relay.client);
        linger(relay.vsock, relay.down.buf()).await;
    }
    Ok(())
}

/// Ends the stream to the agent without a FIN, then reads and drops what
/// arrives until OpenVMM ends the stream from the guest's side, and only then
/// closes the socket.
///
/// The guest may still be sending. Once a write found this socket full,
/// OpenVMM keeps the rest of the guest's bytes; if the socket is closed before
/// it has written them, it queues a reset without removing the connection, and
/// its vsock device panics on that reset (virtio_vsock, connections.rs). A
/// half-close is safe: OpenVMM passes it on as the end of the stream, the
/// agent resets the target and closes, and OpenVMM shuts down its own side,
/// after which it writes no more. A guest that has stopped reading gets the
/// half-close only once it reads again. There is no timeout: no close is safe
/// while the guest may still send, and the relay lingers only while its agent
/// connection is open, which the agent's limit already counts.
async fn linger(mut vsock: PolledSocket<UnixStream>, buf: &mut [u8]) {
    let _ = vsock.get().shutdown(Shutdown::Write);
    while vsock.read(buf).await.is_ok_and(|n| n > 0) {}
}

#[derive(Default)]
struct Pipe {
    buf: Option<Box<[u8]>>,
    start: usize,
    end: usize,
    eof: bool,
    shut: bool,
}

impl Pipe {
    fn is_empty(&self) -> bool {
        self.start == self.end
    }
    /// No room for another chunk until the buffer has been flushed.
    fn chunks_full(&self) -> bool {
        self.end + CHUNK_HEADER >= BUFFER
    }
    fn buf(&mut self) -> &mut [u8] {
        self.buf
            .get_or_insert_with(|| vec![0; BUFFER].into_boxed_slice())
    }
    /// One read if there is room; Ready(true) if bytes or EOF arrived.
    fn fill(
        &mut self,
        cx: &mut Context<'_>,
        from: &mut PolledSocket<UnixStream>,
    ) -> Poll<io::Result<bool>> {
        if self.eof || self.end == BUFFER {
            return Poll::Ready(Ok(false));
        }
        let end = self.end;
        let buf = &mut self.buf()[end..];
        match from.poll_io(cx, InterestSlot::Read, PollEvents::IN, |s| {
            s.get_mut().read(buf)
        }) {
            Poll::Ready(Ok(0)) => self.eof = true,
            Poll::Ready(Ok(n)) => self.end += n,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => return Poll::Pending,
        }
        Poll::Ready(Ok(true))
    }
    /// One read into a new chunk if there is room for its header and some
    /// bytes; Ready(true) if bytes or EOF arrived.
    fn fill_chunk(
        &mut self,
        cx: &mut Context<'_>,
        from: &mut PolledSocket<UnixStream>,
    ) -> Poll<io::Result<bool>> {
        if self.eof || self.chunks_full() {
            return Poll::Ready(Ok(false));
        }
        let at = self.end;
        let buf = &mut self.buf()[at + CHUNK_HEADER..];
        match from.poll_io(cx, InterestSlot::Read, PollEvents::IN, |s| {
            s.get_mut().read(buf)
        }) {
            Poll::Ready(Ok(0)) => self.eof = true,
            Poll::Ready(Ok(n)) => {
                self.buf()[at..at + CHUNK_HEADER].copy_from_slice(&(n as u32).to_le_bytes());
                self.end += CHUNK_HEADER + n;
            }
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => return Poll::Pending,
        }
        Poll::Ready(Ok(true))
    }
    /// Queues `bytes` if they fit.
    fn push(&mut self, bytes: &[u8]) -> bool {
        let at = self.end;
        if at + bytes.len() > BUFFER {
            return false;
        }
        self.buf()[at..at + bytes.len()].copy_from_slice(bytes);
        self.end += bytes.len();
        true
    }
    /// Writes what it can; Ready(true) if any bytes went out.
    fn flush(
        &mut self,
        cx: &mut Context<'_>,
        to: &mut PolledSocket<UnixStream>,
    ) -> Poll<io::Result<bool>> {
        let mut wrote = false;
        while !self.is_empty() {
            let (start, end) = (self.start, self.end);
            let buf = &self.buf()[start..end];
            match to.poll_io(cx, InterestSlot::Write, PollEvents::OUT, |s| {
                s.get_mut().write(buf)
            }) {
                Poll::Ready(Ok(n)) if n > 0 => {
                    self.start += n;
                    wrote = true;
                }
                Poll::Ready(Ok(_)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending if wrote => break,
                Poll::Pending => return Poll::Pending,
            }
        }
        if self.is_empty() {
            (self.start, self.end) = (0, 0);
        }
        Poll::Ready(Ok(wrote))
    }
}

/// HUP: the peer closed both directions; after a half-close, reads return EOF
/// but there is no HUP. Checked now with poll(2): pal_async
/// readiness is cached and its first poll_ready returns Pending, which would
/// turn an abort into a half-close. poll_ready still arms the wakeup.
fn hung_up(cx: &mut Context<'_>, socket: &mut PolledSocket<UnixStream>) -> bool {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let mut fd = libc::pollfd {
            fd: socket.get().as_raw_fd(),
            events: 0,
            revents: 0,
        };
        // SAFETY: one valid pollfd and no timeout.
        if unsafe { libc::poll(&mut fd, 1, 0) } > 0
            && fd.revents & (libc::POLLHUP | libc::POLLERR) != 0
        {
            return true;
        }
    }
    socket
        .poll_ready(cx, PollEvents::HUP | PollEvents::ERR)
        .is_ready()
}

struct Relay {
    client: PolledSocket<UnixStream>,
    vsock: PolledSocket<UnixStream>,
    /// Client to guest, in chunks; `shut` once the FIN chunk went out.
    up: Pipe,
    /// Guest to client.
    down: Pipe,
    /// The client's FIN is queued as an empty chunk.
    fin_queued: bool,
    /// The guest side was reset: deliver what it sent, then close the client.
    guest_reset: bool,
}

impl Relay {
    /// Ready when the relay is over. Unless the guest ended the stream, the
    /// vsock then lingers until it does ([`linger`]).
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        for _ in 0..ROUNDS {
            let mut progress = false;
            // Client to guest.
            if !self.guest_reset {
                match self.up.fill_chunk(cx, &mut self.client) {
                    Poll::Ready(Ok(got)) => progress |= got,
                    // The client is gone: abort, so the guest application gets RST.
                    Poll::Ready(Err(_)) => return Poll::Ready(()),
                    Poll::Pending => {}
                }
                // A close before the guest's EOF is an abort; a half-close is
                // not. Checked at the client's EOF, and while the buffer is
                // full: if the guest stopped reading, the client is still
                // released now, and OpenVMM passes the abort on once the guest
                // reads again.
                // What the client sent before it still goes out if the vsock
                // takes it now.
                if (self.up.eof || self.up.chunks_full())
                    && !self.down.shut
                    && hung_up(cx, &mut self.client)
                {
                    let _ = self.up.flush(cx, &mut self.vsock);
                    return Poll::Ready(());
                }
                if self.up.eof && !self.fin_queued && self.up.push(&[0; CHUNK_HEADER]) {
                    self.fin_queued = true;
                    progress = true;
                }
                match self.up.flush(cx, &mut self.vsock) {
                    Poll::Ready(Ok(wrote)) => progress |= wrote,
                    Poll::Ready(Err(_)) => self.guest_reset = true,
                    Poll::Pending => {}
                }
                // The vsock stays open: its end before the guest's EOF is
                // how an abort reaches the agent.
                if self.fin_queued && self.up.is_empty() && !self.up.shut {
                    self.up.shut = true;
                    progress = true;
                }
            } else if !self.down.shut && hung_up(cx, &mut self.client) {
                return Poll::Ready(());
            }
            // Guest to client.
            match self.down.fill(cx, &mut self.vsock) {
                Poll::Ready(Ok(got)) => progress |= got,
                Poll::Ready(Err(_)) => {
                    self.down.eof = true;
                    self.guest_reset = true;
                }
                Poll::Pending => {}
            }
            // EOF with HUP while the client still sends: the guest closed both
            // directions (target reset, or the agent refused the connection).
            if self.down.eof && !self.up.shut && !self.guest_reset && hung_up(cx, &mut self.vsock) {
                self.guest_reset = true;
                progress = true;
            }
            match self.down.flush(cx, &mut self.client) {
                Poll::Ready(Ok(wrote)) => progress |= wrote,
                Poll::Ready(Err(_)) => return Poll::Ready(()),
                Poll::Pending => {}
            }
            if self.down.eof && self.down.is_empty() && self.guest_reset {
                // Close the client fully: EOF, POLLHUP, and failing writes.
                return Poll::Ready(());
            }
            if self.down.eof && self.down.is_empty() && !self.down.shut {
                if self.client.get().shutdown(Shutdown::Write).is_err() {
                    return Poll::Ready(());
                }
                self.down.shut = true;
                progress = true;
            }
            if self.up.shut && self.down.shut {
                return Poll::Ready(());
            }
            if !progress {
                return Poll::Pending;
            }
        }
        // Still busy: let other relays and runtime tasks run.
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;
    use std::os::unix::net::{UnixListener as StdListener, UnixStream as StdStream};
    use std::time::Duration;

    /// OpenVMM's end of the hybrid vsock socket: answers `CONNECT`, then hands
    /// each connection over as the agent's end.
    fn fake_vsock(base: &Path) -> std::sync::mpsc::Receiver<StdStream> {
        let listener = StdListener::bind(base).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut line = Vec::new();
                while line.last() != Some(&b'\n') {
                    let mut byte = [0];
                    stream.read_exact(&mut byte).unwrap();
                    line.push(byte[0]);
                }
                assert_eq!(line, format!("CONNECT {PROXY_PORT}\n").as_bytes());
                stream.write_all(b"OK 1\n").unwrap();
                if tx.send(stream).is_err() {
                    return;
                }
            }
        });
        rx
    }

    /// What the agent reads: the chunks' bytes, and whether the FIN came
    /// before the end of the stream.
    fn chunks(agent: &mut impl Read) -> (Vec<u8>, bool) {
        let mut data = Vec::new();
        loop {
            let mut len = [0; 4];
            if agent.read_exact(&mut len).is_err() {
                return (data, false);
            }
            let mut chunk = vec![0; u32::from_le_bytes(len) as usize];
            if chunk.is_empty() {
                return (data, true);
            }
            if agent.read_exact(&mut chunk).is_err() {
                return (data, false);
            }
            data.extend(chunk);
        }
    }

    /// As the client checks for a reset: a zero-length send fails.
    fn hung_up(client: &StdStream) -> bool {
        // SAFETY: a valid socket and an empty buffer.
        unsafe { libc::send(client.as_raw_fd(), std::ptr::null(), 0, libc::MSG_NOSIGNAL) < 0 }
    }

    fn read_all(stream: &mut StdStream) -> Vec<u8> {
        let mut data = Vec::new();
        stream.read_to_end(&mut data).unwrap();
        data
    }

    /// Half-close both ways, and abort both ways, as yagna and the agent see it.
    #[tokio::test(flavor = "multi_thread")]
    async fn half_close_and_abort() {
        let mut vsock = GuestVsock::new(SocketDir::create().unwrap());
        let agents = fake_vsock(vsock.base());
        let path = vsock.connect_endpoint().unwrap();
        tokio::task::spawn_blocking(move || {
            let connect = || {
                let client = StdStream::connect(&path).unwrap();
                client
                    .set_read_timeout(Some(Duration::from_secs(10)))
                    .unwrap();
                let agent = agents.recv_timeout(Duration::from_secs(10)).unwrap();
                agent
                    .set_read_timeout(Some(Duration::from_secs(10)))
                    .unwrap();
                agent
                    .set_write_timeout(Some(Duration::from_secs(10)))
                    .unwrap();
                (client, agent)
            };

            // The client's FIN arrives after its bytes; the guest still sends.
            let (mut client, mut agent) = connect();
            client.write_all(b"hello").unwrap();
            client.shutdown(Shutdown::Write).unwrap();
            assert_eq!(chunks(&mut agent), (b"hello".to_vec(), true));
            agent.write_all(b"bye").unwrap();
            agent.shutdown(Shutdown::Write).unwrap();
            assert_eq!(read_all(&mut client), b"bye");
            drop(client);
            assert_eq!(read_all(&mut agent), b"");

            // A client close before EOF: the vsock ends without a FIN.
            let (client, mut agent) = connect();
            client.shutdown(Shutdown::Both).unwrap();
            assert!(!chunks(&mut agent).1);

            // The same after the client's FIN, while the guest still sends.
            let (mut client, mut agent) = connect();
            client.write_all(b"y").unwrap();
            client.shutdown(Shutdown::Write).unwrap();
            assert_eq!(chunks(&mut agent), (b"y".to_vec(), true));
            drop(client);
            assert_eq!(read_all(&mut agent), b"");

            // A guest that stopped reading: the client writes until all buffers
            // are full. Its close is still an abort, its FIN still is not.
            let fill = |mut client: &StdStream| {
                client.set_nonblocking(true).unwrap();
                let (block, mut sent, mut idle) = (vec![7; 64 * 1024], 0, 0);
                while idle < 20 {
                    match client.write(&block) {
                        Ok(n) => (sent, idle) = (sent + n, 0),
                        Err(_) => {
                            idle += 1;
                            std::thread::sleep(Duration::from_millis(10));
                        }
                    }
                }
                client.set_nonblocking(false).unwrap();
                sent
            };
            // The stream ends without a FIN, but the socket stays open, and
            // takes what the guest sends, until the guest closes its side.
            let (client, mut agent) = connect();
            fill(&client);
            drop(client);
            let stream = read_all(&mut agent);
            assert!(!chunks(&mut &stream[..]).1);
            let until = std::time::Instant::now() + Duration::from_secs(3);
            while std::time::Instant::now() < until {
                (&agent).write_all(&[1; 64 * 1024]).unwrap();
                std::thread::sleep(Duration::from_millis(10));
            }
            assert!(
                !hung_up(&agent),
                "the vsock closed while the guest's side is open"
            );
            agent.shutdown(Shutdown::Write).unwrap();
            let closed = (0..100).any(|_| {
                std::thread::sleep(Duration::from_millis(10));
                hung_up(&agent)
            });
            assert!(closed, "the vsock is still open after the guest closed");
            let (client, mut agent) = connect();
            let sent = fill(&client);
            client.shutdown(Shutdown::Write).unwrap();
            let (data, fin) = chunks(&mut agent);
            assert_eq!((data.len(), fin), (sent, true));
            assert!(data.iter().all(|&byte| byte == 7));

            // The guest closes both ways (the target reset): the bytes it sent,
            // then a full close of the client's socket.
            let (mut client, agent) = connect();
            (&agent).write_all(b"z").unwrap();
            agent.shutdown(Shutdown::Both).unwrap();
            assert_eq!(read_all(&mut client), b"z");
            for _ in 0..100 {
                if hung_up(&client) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            panic!("the client's socket is still open after the guest reset");
        })
        .await
        .unwrap();
    }
}
