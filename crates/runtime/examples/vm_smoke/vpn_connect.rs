//! VPN_CONNECT against the probe's `tcp-server` in the VM. The default bulk
//! size is small; `VM_SMOKE_VPN_CONNECT_MIB=256` gives the measured run.
use anyhow::{bail, ensure};
use futures::lock::Mutex;
use std::{
    io::{ErrorKind, Read, Write},
    net::Shutdown,
    os::unix::net::UnixStream,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};
use ya_runtime_sdk::runtime_api::{deploy::ContainerEndpoint, server};
use ya_runtime_vm::{guest_agent_comm::RedirectFdType, vmrt::RuntimeData};
use ya_vm_agent_protocol::{PROXY_VERSION, ProxyOpen, ProxyResult, decode_proxy, proxy_frame};

const PORT: u16 = 7000;
const VPN_CONNECT: i32 = 2;

fn mapped(ip: [u8; 4]) -> [u8; 16] {
    let mut addr = [0; 16];
    addr[10..12].copy_from_slice(&[0xff, 0xff]);
    addr[12..].copy_from_slice(&ip);
    addr
}
fn open_to(ip: [u8; 4], port: u16) -> ProxyOpen {
    ProxyOpen {
        version: PROXY_VERSION,
        iface: 0,
        addr: mapped(ip),
        port,
        connect_timeout_ms: 5000,
    }
}
const VM: [u8; 4] = [10, 71, 0, 2];

fn fnv(mut hash: u64, bytes: &[u8]) -> u64 {
    for byte in bytes {
        hash = (hash ^ u64::from(*byte)).wrapping_mul(0x100000001b3);
    }
    hash
}
fn pattern(offset: u64, bytes: &mut [u8]) {
    for (i, byte) in bytes.iter_mut().enumerate() {
        let i = offset + i as u64;
        *byte = (i ^ (i >> 11) ^ (i >> 23)) as u8;
    }
}

#[derive(Clone)]
struct Proxy(PathBuf);
impl Proxy {
    fn raw(&self, frame: &[u8]) -> anyhow::Result<(UnixStream, ProxyResult)> {
        let mut stream = UnixStream::connect(&self.0)?;
        stream.set_read_timeout(Some(Duration::from_secs(40)))?;
        stream.write_all(frame)?;
        let mut len = [0; 4];
        stream.read_exact(&mut len)?;
        let mut body = vec![0; u32::from_le_bytes(len) as usize];
        ensure!(body.len() <= 64, "oversized ProxyResult");
        stream.read_exact(&mut body)?;
        Ok((stream, decode_proxy(&body)?))
    }
    fn result(&self, open: &ProxyOpen) -> anyhow::Result<ProxyResult> {
        Ok(self.raw(&proxy_frame(open)?)?.1)
    }
    /// A connection to the tcp-server, after its command bytes.
    fn command(&self, command: &[u8]) -> anyhow::Result<UnixStream> {
        match self.raw(&proxy_frame(&open_to(VM, PORT))?)? {
            (mut stream, ProxyResult::Connected { .. }) => {
                stream.write_all(command)?;
                Ok(stream)
            }
            (_, other) => bail!("tcp-server connect: {other:?}"),
        }
    }
    fn query(&self, tag: u8) -> anyhow::Result<String> {
        let mut stream = self.command(&[b'Q', tag])?;
        let mut answer = String::new();
        stream.read_to_string(&mut answer)?;
        Ok(answer.trim().into())
    }
    fn upload(&self, size: u64) -> anyhow::Result<f64> {
        let mut expected = FNV;
        let mut chunk = vec![0; 1 << 20];
        for offset in (0..size).step_by(chunk.len()) {
            pattern(offset, &mut chunk);
            expected = fnv(expected, &chunk);
        }
        let start = Instant::now();
        let mut stream = self.command(b"U")?;
        for offset in (0..size).step_by(chunk.len()) {
            pattern(offset, &mut chunk);
            stream.write_all(&chunk)?;
        }
        stream.shutdown(Shutdown::Write)?;
        let mut answer = String::new();
        stream.read_to_string(&mut answer)?;
        let seconds = start.elapsed().as_secs_f64();
        ensure!(
            answer.trim() == format!("{size} {expected:016x}"),
            "upload checksum: guest saw {answer:?}"
        );
        Ok(size as f64 / (1 << 20) as f64 / seconds)
    }
    fn download(&self, size: u64) -> anyhow::Result<f64> {
        let start = Instant::now();
        let mut stream = self.command(&[&b"D"[..], &size.to_le_bytes()].concat())?;
        let (mut buf, mut expected) = (vec![0; 1 << 20], vec![0; 1 << 20]);
        let (mut received, mut hash, mut expected_hash) = (0, FNV, FNV);
        loop {
            let n = stream.read(&mut buf)?;
            if n == 0 {
                break;
            }
            pattern(received, &mut expected[..n]);
            ensure!(buf[..n] == expected[..n], "download differs at {received}");
            (hash, expected_hash) = (fnv(hash, &buf[..n]), fnv(expected_hash, &expected[..n]));
            received += n as u64;
        }
        let seconds = start.elapsed().as_secs_f64();
        ensure!(
            received == size && hash == expected_hash,
            "download: {received} of {size} bytes"
        );
        stream.shutdown(Shutdown::Write)?;
        Ok(size as f64 / (1 << 20) as f64 / seconds)
    }
}
const FNV: u64 = 0xcbf29ce484222325;

fn errno(result: ProxyResult) -> Option<u32> {
    match result {
        ProxyResult::Failed { errno } => Some(errno),
        ProxyResult::Connected { .. } => None,
    }
}

/// Every check that needs no process control, on a blocking thread.
fn connection_checks(proxy: &Proxy, mib: u64) -> anyhow::Result<()> {
    // The server may still be starting.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match proxy.raw(&proxy_frame(&open_to(VM, PORT))?)? {
            (mut stream, ProxyResult::Connected { .. }) => {
                stream.write_all(b"H")?;
                stream.shutdown(Shutdown::Write)?;
                ensure!(stream.read(&mut [0])? == 0, "tcp-server hold");
                break;
            }
            (_, result) if errno(result) == Some(libc::ECONNREFUSED as u32) => {
                ensure!(Instant::now() < deadline, "tcp-server did not start");
                std::thread::sleep(Duration::from_millis(50));
            }
            (_, result) => bail!("tcp-server: {result:?}"),
        }
    }
    let cases = [
        ("no listener", open_to(VM, PORT + 1), libc::ECONNREFUSED),
        ("loopback", open_to([127, 0, 0, 1], PORT), libc::EACCES),
        ("VPN gateway", open_to([10, 71, 0, 1], PORT), libc::EACCES),
        ("INET address", open_to([10, 72, 0, 2], PORT), libc::EACCES),
        ("other host", open_to([198, 18, 1, 1], PORT), libc::EACCES),
        (
            "INET iface",
            ProxyOpen {
                iface: 1,
                ..open_to(VM, PORT)
            },
            libc::EACCES,
        ),
        (
            "version 2",
            ProxyOpen {
                version: 2,
                ..open_to(VM, PORT)
            },
            libc::EPROTONOSUPPORT,
        ),
    ];
    for (name, open, expected) in cases {
        let result = proxy.result(&open)?;
        ensure!(errno(result) == Some(expected as u32), "{name}: {result:?}");
    }
    let mut corrupt = proxy_frame(&open_to(VM, PORT))?;
    corrupt[6] ^= 1;
    for frame in [corrupt, vec![200, 0, 0, 0]] {
        let result = proxy.raw(&frame)?.1;
        ensure!(
            errno(result) == Some(libc::EINVAL as u32),
            "malformed frame: {result:?}"
        );
    }
    println!(
        "VPN_CONNECT_ERRORS_OK: ECONNREFUSED; EACCES for loopback, gateway, INET, other host and iface 1; EPROTONOSUPPORT; EINVAL"
    );

    // Host half-close: the echo arrives in full, then the guest's FIN.
    let mut echo = proxy.command(b"E")?;
    let sent: Vec<u8> = (0..1_000_003u32).map(|i| (i % 251) as u8).collect();
    let mut writer = echo.try_clone()?;
    let data = sent.clone();
    let writing = std::thread::spawn(move || -> std::io::Result<()> {
        writer.write_all(&data)?;
        writer.shutdown(Shutdown::Write)
    });
    let mut back = Vec::new();
    echo.read_to_end(&mut back)?;
    writing.join().unwrap()?;
    ensure!(
        back == sent,
        "echo returned {} of {} bytes",
        back.len(),
        sent.len()
    );
    // Guest half-close: EOF first, the host can still send.
    let mut fin = proxy.command(b"F\x01")?;
    let mut got = Vec::new();
    fin.read_to_end(&mut got)?;
    ensure!(got == b"FIN", "guest FIN: {got:?}");
    fin.write_all(&[7; 100_000])?;
    fin.shutdown(Shutdown::Write)?;
    ensure!(
        proxy.query(1)? == "read 100000 after FIN",
        "guest half-close outcome"
    );
    println!(
        "VPN_CONNECT_HALF_CLOSE_OK: host FIN after 1000003 echoed bytes; 100000 bytes after the guest's FIN"
    );

    let size = mib << 20;
    let up = proxy.upload(size)?;
    let down = proxy.download(size)?;
    println!(
        "VPN_CONNECT_BULK_OK: {mib} MiB each way, checksummed; upload {up:.1} MiB/s, download {down:.1} MiB/s"
    );

    // 64 connections at once; the 65th is refused with EAGAIN. The agent
    // frees a slot just after the host sees the close; let earlier ones go.
    std::thread::sleep(Duration::from_millis(200));
    let held = (0..64)
        .map(|_| proxy.command(b"H"))
        .collect::<anyhow::Result<Vec<_>>>()?;
    let result = proxy.result(&open_to(VM, PORT))?;
    ensure!(
        errno(result) == Some(libc::EAGAIN as u32),
        "65th connection: {result:?}"
    );
    for mut stream in held {
        stream.shutdown(Shutdown::Write)?;
        ensure!(stream.read(&mut [0])? == 0, "held connection");
    }
    // Slots are released once both directions are closed.
    let deadline = Instant::now() + Duration::from_secs(5);
    while errno(proxy.result(&open_to(VM, PORT))?).is_some() {
        ensure!(Instant::now() < deadline, "slots were not released");
        std::thread::sleep(Duration::from_millis(20));
    }
    println!("VPN_CONNECT_LIMIT_OK: 64 open, the 65th got EAGAIN, slots released after close");

    // Host abort: closing before EOF resets the target.
    drop(proxy.command(b"A\x02")?);
    let outcome = proxy.query(2)?;
    ensure!(
        outcome == format!("reset errno {}", libc::ECONNRESET),
        "abort: {outcome}"
    );
    // An abort after a half-close arrives as RST once OpenVMM gives up.
    let late = proxy.command(b"A\x03")?;
    late.shutdown(Shutdown::Write)?;
    std::thread::sleep(Duration::from_millis(200));
    drop(late);
    let late = proxy.query(3)?;
    ensure!(
        late.starts_with("eof then reset"),
        "abort after half-close: {late}"
    );
    // Target reset: EOF, then the socket is closed in both directions.
    let mut reset = proxy.command(b"R")?;
    ensure!(reset.read(&mut [0; 16])? == 0, "reset target sent data");
    let error = reset.write_all(&[0; 65536]).unwrap_err();
    ensure!(
        matches!(
            error.kind(),
            ErrorKind::BrokenPipe | ErrorKind::ConnectionReset
        ),
        "write after target reset: {error}"
    );
    println!(
        "VPN_CONNECT_RESET_OK: host close -> target {outcome}; after half-close -> {late}; target RST -> host EOF, write {:?}",
        error.kind()
    );
    Ok(())
}

fn summary(mut values: Vec<Duration>) -> String {
    values.sort();
    let ms = |d: Duration| d.as_secs_f64() * 1000.0;
    format!(
        "n={} p50={:.1} ms p90={:.1} ms max={:.1} ms",
        values.len(),
        ms(values[values.len() / 2]),
        ms(values[values.len() * 9 / 10]),
        ms(values[values.len() - 1])
    )
}

pub async fn check(
    data: &Arc<Mutex<RuntimeData>>,
    events: &mut super::Statuses,
) -> anyhow::Result<()> {
    let mib = std::env::var("VM_SMOKE_VPN_CONNECT_MIB")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(8u64);
    let ga = data.lock().await.ga()?;
    let pipes = [
        None,
        Some(RedirectFdType::RedirectFdPipeBlocking(4096)),
        Some(RedirectFdType::RedirectFdPipeBlocking(4096)),
    ];
    let server = ga
        .lock()
        .await
        .run_process(
            "/mnt/out/probe",
            &["probe", "tcp-server", &PORT.to_string()],
            None,
            0,
            0,
            &pipes,
            Some("/"),
        )
        .await?
        .map_err(|e| anyhow::anyhow!("tcp-server exec: {e}"))?;
    let join = |networks| {
        ya_runtime_vm::join_network(
            data.clone(),
            server::CreateNetwork {
                interface: VPN_CONNECT,
                networks,
                hosts: Default::default(),
            },
        )
    };
    let ContainerEndpoint::UnixStream(path) =
        join(vec![]).await.map_err(|e| anyhow::anyhow!("{e:?}"))?
    else {
        bail!("VPN_CONNECT returned no Unix stream");
    };
    let again = join(vec![]).await.map_err(|e| anyhow::anyhow!("{e:?}"))?;
    ensure!(
        matches!(again, ContainerEndpoint::UnixStream(p) if p == path),
        "second VPN_CONNECT"
    );
    ensure!(
        join(vec![Default::default()]).await.is_err(),
        "VPN_CONNECT accepted networks"
    );
    let proxy = Proxy(path);
    let checks = proxy.clone();
    tokio::task::spawn_blocking(move || connection_checks(&checks, mib)).await??;

    // Process control during bulk traffic: run a command, wait for its exit.
    let mut command = async || -> anyhow::Result<Duration> {
        let start = Instant::now();
        let pid = ga
            .lock()
            .await
            .run_process(
                "/mnt/out/probe",
                &["probe", "exit"],
                None,
                0,
                0,
                &[None, None, None],
                Some("/"),
            )
            .await?
            .map_err(|e| anyhow::anyhow!("exit probe: {e}"))?;
        ensure!(events.collect(pid).await?.2 == 0);
        Ok(start.elapsed())
    };
    let mut idle = Vec::new();
    for _ in 0..20 {
        idle.push(command().await?);
    }
    let size = mib << 20;
    let (up, down) = (proxy.clone(), proxy.clone());
    let bulk = tokio::task::spawn_blocking(move || {
        let upload = std::thread::spawn(move || up.upload(size));
        let download = down.download(size);
        (upload.join().unwrap(), download)
    });
    let mut busy = Vec::new();
    while !bulk.is_finished() || busy.len() < 5 {
        busy.push(command().await?);
    }
    let (upload, download) = bulk.await?;
    let (upload, download) = (upload?, download?);
    println!(
        "VPN_CONNECT_FAIRNESS_OK: command run-to-exit idle {}; during {mib} MiB up + {mib} MiB down at once ({upload:.1} / {download:.1} MiB/s) {}",
        summary(idle),
        summary(busy)
    );

    ensure!(ga.lock().await.kill(server).await?.is_ok());
    let (_, err, status) = events.collect(server).await?;
    ensure!(
        status == 9 && err.is_empty(),
        "tcp-server: status {status}, {}",
        String::from_utf8_lossy(&err)
    );
    println!("VPN_CONNECT_OK");
    Ok(())
}
