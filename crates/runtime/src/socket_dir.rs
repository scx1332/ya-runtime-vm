//! One private directory per VM for its Unix sockets: OpenVMM's hybrid vsock
//! socket (`vsock`), which reaches every vsock port the guest listens on, the
//! guest agent's TCP proxy included; the sockets that receive the guest's
//! connections to host port P (`vsock_P`), the guest agent's control channel
//! among them; and the VPN_CONNECT socket. Directly in the shared temp dir,
//! another user could take one of these names first and, with a permissive
//! umask, connect to the sockets; inside the directory they can do neither.
use anyhow::Context;
use std::io;
use std::path::{Path, PathBuf};

/// `sun_path` holds 108 bytes, the terminating NUL included.
const MAX_SOCKET_PATH: usize = 107;
/// The longest socket name: OpenVMM's `<base>_<port>` for any u32 port.
const MAX_NAME: usize = "vsock_4294967295".len();

/// Created with mode 0700 under a new random name, never at an existing
/// path, and removed with its sockets on drop. A runtime that dies without
/// dropping it leaves it behind, still private and never used again.
pub struct SocketDir(PathBuf);

impl SocketDir {
    /// In the temp dir, with one mkdir: in a sticky `/tmp` no other user can
    /// take, rename or enter it. Not in the activity's work dir, whose path
    /// is too long, nor in `$XDG_RUNTIME_DIR`, which logind removes on logout
    /// even while VMs run.
    pub fn create() -> anyhow::Result<Self> {
        Self::create_in(&std::env::temp_dir())
    }

    fn create_in(parent: &Path) -> anyhow::Result<Self> {
        let dir = parent.join(format!("ya-vm-{:016x}", rand::random::<u64>()));
        let longest = dir.as_os_str().len() + 1 + MAX_NAME;
        anyhow::ensure!(
            longest <= MAX_SOCKET_PATH,
            "socket paths in {} would take {longest} bytes, more than the {MAX_SOCKET_PATH} \
             of a Unix socket address: set TMPDIR to a shorter directory",
            parent.display()
        );
        create_private(&dir)
            .with_context(|| format!("creating socket directory {}", dir.display()))?;
        Ok(Self(dir))
    }

    pub fn join(&self, name: &str) -> PathBuf {
        debug_assert!(name.len() <= MAX_NAME);
        self.0.join(name)
    }
}

impl Drop for SocketDir {
    fn drop(&mut self) {
        if let Err(error) = std::fs::remove_dir_all(&self.0)
            && error.kind() != io::ErrorKind::NotFound
        {
            log::warn!(
                "failed to remove socket directory {}: {error}",
                self.0.display()
            );
        }
    }
}

/// Creates a directory only this user can enter (mode 0700 on Unix; the
/// umask can only take bits away). Fails if anything exists at `path`.
pub fn create_private(path: &Path) -> io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(path)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// Mode 0700, removed with the sockets in it; a path too long for a
    /// socket address is refused before anything is created.
    #[test]
    fn private_and_removed() {
        let parent = tempfile::tempdir().unwrap();
        let dir = SocketDir::create_in(parent.path()).unwrap();
        let meta = std::fs::symlink_metadata(&dir.0).unwrap();
        assert!(meta.is_dir());
        assert_eq!(meta.permissions().mode() & 0o7777, 0o700);
        let _socket = std::os::unix::net::UnixListener::bind(dir.join("vsock_4294967295")).unwrap();
        let path = dir.0.clone();
        drop(dir);
        assert!(!path.exists());

        let long = parent.path().join("x".repeat(MAX_SOCKET_PATH));
        std::fs::create_dir(&long).unwrap();
        assert!(SocketDir::create_in(&long).is_err());
        assert_eq!(std::fs::read_dir(&long).unwrap().count(), 0);
    }
}
