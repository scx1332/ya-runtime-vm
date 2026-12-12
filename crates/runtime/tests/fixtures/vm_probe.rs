// Static Linux workload used by the native OpenVMM integration test.
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{DirEntryExt, MetadataExt, PermissionsExt, symlink};
use std::path::Path;

mod pv_security;

fn files(role: &str) {
    let share = Path::new("/mnt/out");
    let input = share.join("input");
    let metadata = fs::metadata(&input).unwrap();
    assert_eq!(
        (metadata.uid(), metadata.gid(), metadata.mode() & 0o7777),
        (0, 0, 0o777)
    );
    assert_eq!(fs::read(input).unwrap(), b"host data");
    // DNS and host lookups must work for non-root workloads too.
    for path in ["/etc/resolv.conf", "/etc/hosts"] {
        let mode = fs::metadata(path).unwrap().mode();
        assert_eq!(mode & 0o044, 0o044, "{path} mode {mode:o}");
    }
    assert!(
        fs::read_to_string("/etc/resolv.conf")
            .unwrap()
            .contains("nameserver 1.1.1.1")
    );
    assert!(
        fs::read_to_string("/etc/hosts")
            .unwrap()
            .contains("127.0.0.1\tlocalhost")
    );
    // glibc < 2.37 readdir() drops d_ino == 0; musl does not, so check it here.
    let listed: Vec<_> = fs::read_dir(share)
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            assert_ne!(e.ino(), 0, "{:?} has d_ino 0", e.file_name());
            e.file_name()
        })
        .collect();
    assert!(listed.iter().any(|name| name == "input"), "{listed:?}");
    for name in ["outside-link", "outside-hardlink", "outside-directory"] {
        assert!(fs::symlink_metadata(share.join(name)).is_err());
        assert!(!listed.iter().any(|e| e == name));
    }
    assert!(symlink("/etc/passwd", share.join("guest-link")).is_err());
    assert!(fs::hard_link(share.join("input"), share.join("guest-hardlink")).is_err());
    let dir = share.join(role);
    fs::create_dir(&dir).unwrap();
    let file = dir.join("written");
    let bytes = vec![b'Z'; 3 * 1024 * 1024 + 37];
    fs::write(&file, &bytes).unwrap();
    assert_eq!(fs::read(&file).unwrap(), bytes);
    if role == "root" {
        fs::set_permissions(&file, fs::Permissions::from_mode(0o4777)).unwrap();
        std::os::unix::fs::chown(&file, Some(12345), Some(23456)).unwrap();
        let attr = fs::metadata(&file).unwrap();
        assert_eq!(
            (attr.uid(), attr.gid(), attr.mode() & 0o7777),
            (0, 0, 0o777)
        );
    }
    let renamed = dir.join("renamed");
    fs::rename(file, &renamed).unwrap();
    let file = fs::OpenOptions::new().write(true).open(&renamed).unwrap();
    file.set_len(128).unwrap();
    file.sync_all().unwrap();
    assert_eq!(fs::read(renamed).unwrap(), vec![b'Z'; 128]);
    println!("FILES_OK {role}");
}

fn network(mode: &str, mtus: [usize; 2]) {
    for role in 0..=1 {
        let enabled = !((mode == "inet-only" && role == 0) || (mode == "vpn-only" && role == 1));
        assert_eq!(
            Path::new(&format!("/sys/class/net/eth{role}")).exists(),
            enabled
        );
        if !enabled {
            continue;
        }
        let label = if role == 0 { "vpn" } else { "inet" };
        let mtu: usize = fs::read_to_string(format!("/sys/class/net/eth{role}/mtu"))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert_eq!(mtu, mtus[role], "eth{role} MTU sent by the host");
        // IPv6 needs an MTU of at least 1280, so the VPN interface has none.
        for v6 in [false, true]
            .into_iter()
            .take(if role == 0 { 1 } else { 2 })
        {
            let source = if v6 {
                format!("[fd00:{}::2]:0", 71 + role)
            } else {
                format!("10.{}.0.2:0", 71 + role)
            };
            let remote = if v6 {
                format!("[fdff:{}::1]:{}", 71 + role, 18000 + role)
            } else {
                format!("198.{}.1.1:{}", 18 + role, 18000 + role)
            };
            // IPv6 DAD starts after the virtual link becomes ready, not when
            // the address netlink ACK arrives. Check its actual state and keep
            // a finite deadline; missing/failed addresses are not retried.
            let mut socket = None;
            let start = std::time::Instant::now();
            let mut first_state = None;
            for _ in 0..100 {
                match std::net::UdpSocket::bind(&source) {
                    Ok(value) => {
                        socket = Some(value);
                        break;
                    }
                    Err(e) if e.kind() == io::ErrorKind::AddrNotAvailable => {
                        assert!(v6, "IPv4 address missing after netlink ACK: {source}");
                        let state = fs::read_to_string("/proc/net/if_inet6").unwrap();
                        let address: std::net::SocketAddrV6 = source.parse().unwrap();
                        let hex = format!("{:032x}", u128::from(*address.ip()));
                        let fields = state
                            .lines()
                            .find_map(|line| {
                                let fields: Vec<_> = line.split_whitespace().collect();
                                (fields.len() == 6 && fields[0] == hex).then_some(fields)
                            })
                            .unwrap_or_else(|| {
                                panic!("IPv6 address {source} disappeared: {state}")
                            });
                        let flags = u32::from_str_radix(fields[4], 16).unwrap();
                        assert_eq!(
                            flags & 0x08,
                            0,
                            "IPv6 duplicate-address detection failed: {source}: {state}"
                        );
                        assert_ne!(
                            flags & 0x40,
                            0,
                            "IPv6 bind failed without a tentative address: {source}: {state}"
                        );
                        first_state.get_or_insert(state);
                        std::thread::sleep(std::time::Duration::from_millis(100))
                    }
                    Err(e) => panic!("bind {source}: {e}"),
                }
            }
            let socket = socket.unwrap_or_else(|| {
                panic!(
                    "IPv6 DAD did not finish for {source}: {}",
                    fs::read_to_string("/proc/net/if_inet6").unwrap()
                )
            });
            if let Some(state) = first_state {
                eprintln!(
                    "IPv6 {source} became ready after {:?}; initial addresses: {state}",
                    start.elapsed()
                );
            }
            socket
                .set_read_timeout(Some(std::time::Duration::from_secs(3)))
                .unwrap();
            socket.connect(&remote).unwrap();
            // The largest payload fits one frame: IP and UDP headers are 28/48 bytes.
            // The peer rejects IP fragments, so it must arrive unfragmented.
            for size in [32, 257, mtu - if v6 { 48 } else { 28 }] {
                let tag = format!("REQ-{label}-{}-{size}", if v6 { 6 } else { 4 });
                let mut packet: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
                packet[..tag.len()].copy_from_slice(tag.as_bytes());
                assert_eq!(socket.send(&packet).unwrap(), packet.len());
                let mut reply = vec![0; 65536];
                let received = socket.recv(&mut reply).unwrap();
                packet[..3].copy_from_slice(b"ACK");
                assert!(reply[..received] == packet, "{tag} reply differs");
            }
        }
    }
    for (name, value) in [
        ("rmem_default", "1048576"),
        ("rmem_max", "2097152"),
        ("wmem_default", "1048576"),
        ("wmem_max", "2097152"),
    ] {
        let path = format!("/proc/sys/net/core/{name}");
        assert_eq!(fs::read_to_string(&path).unwrap().trim(), value, "{path}");
    }
    println!("NETWORK_OK {mode}");
}

/// FNV-1a; vm_smoke computes the same over what it sent or received.
fn fnv(mut hash: u64, bytes: &[u8]) -> u64 {
    for byte in bytes {
        hash = (hash ^ u64::from(*byte)).wrapping_mul(0x100000001b3);
    }
    hash
}
const FNV: u64 = 0xcbf29ce484222325;
/// Byte `i` of a bulk stream; differs between 64 KiB blocks.
fn pattern(offset: u64, bytes: &mut [u8]) {
    for (i, byte) in bytes.iter_mut().enumerate() {
        let i = offset + i as u64;
        *byte = (i ^ (i >> 11) ^ (i >> 23)) as u8;
    }
}

/// Target of the VPN_CONNECT checks in vm_smoke. The first byte of each
/// connection selects a behaviour; outcomes seen in the guest are kept by
/// tag and returned by 'Q'.
fn tcp_server(port: &str) {
    use std::io::Read;
    use std::net::{TcpListener, TcpStream};
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::{Duration, Instant};
    type Outcomes = Arc<(Mutex<std::collections::HashMap<u8, String>>, Condvar)>;
    fn record(outcomes: &Outcomes, tag: u8, outcome: String) {
        outcomes.0.lock().unwrap().insert(tag, outcome);
        outcomes.1.notify_all();
    }
    fn byte(s: &mut TcpStream) -> io::Result<u8> {
        let mut b = [0];
        s.read_exact(&mut b)?;
        Ok(b[0])
    }
    // I/O errors end only their connection: the host aborts some on purpose,
    // and the probe is built with panic=abort.
    fn serve(mut s: TcpStream, outcomes: Outcomes) -> io::Result<()> {
        let mut buf = vec![0; 65536];
        match byte(&mut s)? {
            // Echo until the host's FIN, then FIN.
            b'E' => loop {
                match s.read(&mut buf)? {
                    0 => return s.shutdown(std::net::Shutdown::Write),
                    n => s.write_all(&buf[..n])?,
                }
            },
            // Upload: count and hash everything until the host's FIN.
            b'U' => {
                let (mut count, mut hash) = (0u64, FNV);
                loop {
                    match s.read(&mut buf)? {
                        0 => break,
                        n => (count, hash) = (count + n as u64, fnv(hash, &buf[..n])),
                    }
                }
                writeln!(s, "{count} {hash:016x}")?;
            }
            // Download: send the pattern, FIN, then wait for the host's FIN.
            b'D' => {
                let mut size = [0; 8];
                s.read_exact(&mut size)?;
                let size = u64::from_le_bytes(size);
                let mut sent = 0;
                while sent < size {
                    let n = (size - sent).min(buf.len() as u64) as usize;
                    pattern(sent, &mut buf[..n]);
                    s.write_all(&buf[..n])?;
                    sent += n as u64;
                }
                s.shutdown(std::net::Shutdown::Write)?;
                while s.read(&mut buf)? != 0 {}
            }
            // Guest half-close: FIN first, then count what still arrives.
            b'F' => {
                let tag = byte(&mut s)?;
                s.write_all(b"FIN")?;
                s.shutdown(std::net::Shutdown::Write)?;
                let mut count = 0;
                loop {
                    match s.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => count += n,
                        Err(e) => {
                            record(&outcomes, tag, format!("error {e}"));
                            return Ok(());
                        }
                    }
                }
                record(&outcomes, tag, format!("read {count} after FIN"));
            }
            // Host abort: expect RST, also after an earlier FIN.
            b'A' => {
                let tag = byte(&mut s)?;
                let outcome = loop {
                    match s.read(&mut buf) {
                        Ok(0) => {
                            let start = Instant::now();
                            break loop {
                                if let Ok(Some(e)) = s.take_error() {
                                    break format!(
                                        "eof then reset errno {} after {} ms",
                                        e.raw_os_error().unwrap_or(0),
                                        start.elapsed().as_millis()
                                    );
                                }
                                if start.elapsed() > Duration::from_secs(6) {
                                    break "eof only".to_string();
                                }
                                std::thread::sleep(Duration::from_millis(10));
                            };
                        }
                        Ok(_) => {}
                        Err(e) => break format!("reset errno {}", e.raw_os_error().unwrap_or(0)),
                    }
                };
                record(&outcomes, tag, outcome);
            }
            // Guest reset: close with SO_LINGER 0, which sends RST.
            b'R' => {
                #[repr(C)]
                struct Linger(i32, i32);
                unsafe extern "C" {
                    fn setsockopt(
                        fd: i32,
                        level: i32,
                        name: i32,
                        value: *const Linger,
                        len: u32,
                    ) -> i32;
                }
                use std::os::fd::AsRawFd;
                // SAFETY: a valid socket and a live, initialized struct linger.
                let set = unsafe { setsockopt(s.as_raw_fd(), 1, 13, &Linger(1, 0), 8) };
                assert_eq!(set, 0, "SO_LINGER");
            }
            // Hold until the host's FIN.
            b'H' => while s.read(&mut buf)? != 0 {},
            b'Q' => {
                let tag = byte(&mut s)?;
                let (outcomes, changed) = &*outcomes;
                let deadline = Instant::now() + Duration::from_secs(10);
                let mut map = outcomes.lock().unwrap();
                while !map.contains_key(&tag) && Instant::now() < deadline {
                    map = changed
                        .wait_timeout(map, Duration::from_millis(100))
                        .unwrap()
                        .0;
                }
                let outcome = map.get(&tag).cloned().unwrap_or("none".into());
                drop(map);
                writeln!(s, "{outcome}")?;
            }
            other => panic!("unknown tcp-server command {other}"),
        }
        Ok(())
    }
    let listener = TcpListener::bind(format!("0.0.0.0:{port}")).unwrap();
    let outcomes = Outcomes::default();
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let outcomes = outcomes.clone();
        std::thread::spawn(move || serve(stream, outcomes));
    }
}

fn main() {
    let args: Vec<_> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("volumes") => {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(
                fs::metadata("/tmp/cache").unwrap().dev(),
                fs::metadata("/dev/vdb").unwrap().rdev()
            );
            assert_ne!(
                fs::metadata("/dev/shm/cache").unwrap().dev(),
                fs::metadata("/dev/shm").unwrap().dev()
            );
            fs::write("/tmp/cache/disk-marker", b"disk").unwrap();
            fs::write("/dev/shm/cache/ram-marker", b"ram").unwrap();
            let mut file = fs::File::create("/tmp/size-check").unwrap();
            let error = file.write_all(&vec![0; 9 * 1024 * 1024]).unwrap_err();
            assert_eq!(
                error.raw_os_error(),
                Some(28),
                "configured 8 MiB /tmp limit is missing"
            );
            drop(file);
            fs::remove_file("/tmp/size-check").unwrap();
            println!("VOLUMES_OK");
        }
        Some("pv-security") => pv_security::run(),
        Some("network") => network(&args[2], [3, 4].map(|i| args[i].parse().unwrap())),
        Some("files") => files(&args[2]),
        Some("burst") => {
            io::stdout().write_all(&vec![b'A'; 262144]).unwrap();
            io::stderr().write_all(&vec![b'B'; 196608]).unwrap();
            io::stdout().write_all(b"END").unwrap();
            std::process::exit(37);
        }
        Some("sleep") => std::thread::sleep(std::time::Duration::from_secs(60)),
        Some("background") => {
            // Like `sh -c 'server &'`: the descendant inherits stdout/stderr.
            std::process::Command::new(&args[0])
                .arg("sleep")
                .spawn()
                .unwrap();
            println!("BACKGROUND_STARTED");
        }
        Some("exit") => (),
        // Started with the VM as its entrypoint; vm_smoke checks every byte.
        Some("entrypoint") => {
            let signal = Path::new("/tmp/entrypoint-go");
            for _ in 0..1200 {
                if signal.exists() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            assert!(signal.exists(), "entrypoint was not signalled");
            let (mut out, mut err) = (Vec::new(), Vec::new());
            for line in 0..200_000 {
                out.extend(format!("OUT {line:07}\n").bytes());
                if line % 16 == 0 {
                    err.extend(format!("ERR {line:07}\n").bytes());
                }
            }
            // Interleave both streams in pipe-sized writes.
            let mut stderr = err.chunks(4096);
            for chunk in out.chunks(65536) {
                io::stdout().write_all(chunk).unwrap();
                if let Some(chunk) = stderr.next() {
                    io::stderr().write_all(chunk).unwrap();
                }
            }
            for chunk in stderr {
                io::stderr().write_all(chunk).unwrap();
            }
            io::stdout().flush().unwrap();
            std::process::exit(42);
        }
        Some("signal-entrypoint") => fs::write("/tmp/entrypoint-go", b"go").unwrap(),
        Some("cwd") => println!("{}", std::env::current_dir().unwrap().display()),
        Some("tcp-server") => tcp_server(&args[2]),
        _ => panic!("unknown probe mode"),
    }
}
