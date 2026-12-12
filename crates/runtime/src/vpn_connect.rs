//! `CreateNetwork(VPN_CONNECT)`: a Unix socket whose connections are relayed
//! to the guest agent's connect-and-pipe port through OpenVMM's hybrid vsock
//! (`CONNECT <port>\n` on the VM's base socket). Each relayed connection
//! carries `ProxyOpen`, `ProxyResult` and then raw bytes; the relay adds
//! nothing. It keeps half-closes and turns a full close before EOF into an
//! abort, as described for the agent.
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
/// Relays open at once; more are refused with EAGAIN, like the agent's 64.
const MAX_RELAYS: usize = 128;
const BUFFER: usize = 64 * 1024;
/// Work per wakeup before a busy relay yields to other tasks.
const ROUNDS: usize = 16;

/// The VM's hybrid vsock socket, which host-initiated connections need while
/// the VM runs, and the VPN_CONNECT listener once requested. Dropping it
/// removes both paths and stops accepting.
pub struct GuestVsock {
    base: PathBuf,
    listener: Option<(PathBuf, tokio::task::JoinHandle<()>)>,
}

impl GuestVsock {
    pub fn new(base: PathBuf) -> Self {
        Self {
            base,
            listener: None,
        }
    }

    /// The VPN_CONNECT socket path; the listener starts on the first call.
    pub fn connect_endpoint(&mut self) -> io::Result<PathBuf> {
        if let Some((path, _)) = &self.listener {
            return Ok(path.clone());
        }
        // Not `<base>_<n>`: OpenVMM sends guest connections to such paths.
        let path = self.base.with_extension("vpn-connect.sock");
        let listener = UnixListener::bind(&path)?;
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
        let listener = self.listener.take().map(|(path, task)| {
            task.abort();
            path
        });
        for path in [Some(self.base.clone()), listener].into_iter().flatten() {
            if let Err(error) = std::fs::remove_file(&path)
                && error.kind() != io::ErrorKind::NotFound
            {
                log::warn!("failed to remove socket {}: {error}", path.display());
            }
        }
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
        guest_reset: false,
    };
    poll_fn(|cx| relay.poll(cx)).await;
    Ok(())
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

/// HUP on a socket whose reads already returned EOF: the peer closed both
/// directions, not just its write side. Checked now with poll(2): pal_async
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
    /// Client to guest.
    up: Pipe,
    /// Guest to client.
    down: Pipe,
    /// The guest side was reset: deliver what it sent, then close the client.
    guest_reset: bool,
}

impl Relay {
    /// Ready when the relay is over; dropping both sockets then closes them.
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        for _ in 0..ROUNDS {
            let mut progress = false;
            // Client to guest.
            if !self.guest_reset {
                match self.up.fill(cx, &mut self.client) {
                    Poll::Ready(Ok(got)) => progress |= got,
                    // The client is gone: abort, so the guest application gets RST.
                    Poll::Ready(Err(_)) => return Poll::Ready(()),
                    Poll::Pending => {}
                }
                // A close before the guest's EOF is an abort; a half-close is not.
                if self.up.eof && !self.down.shut && hung_up(cx, &mut self.client) {
                    return Poll::Ready(());
                }
                match self.up.flush(cx, &mut self.vsock) {
                    Poll::Ready(Ok(wrote)) => progress |= wrote,
                    Poll::Ready(Err(_)) => self.guest_reset = true,
                    Poll::Pending => {}
                }
                if self.up.eof && self.up.is_empty() && !self.up.shut && !self.guest_reset {
                    if self.vsock.get().shutdown(Shutdown::Write).is_err() {
                        self.guest_reset = true;
                    }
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
