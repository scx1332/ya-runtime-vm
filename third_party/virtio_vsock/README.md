# OpenVMM virtio-vsock patch

Source: Microsoft OpenVMM, commit
`8a150698f4b8e39344f4c7099b53e20b5d54f72e`, directory
`vm/devices/virtio/virtio_vsock`. The MIT license and source copyright notices
are preserved. This copy includes the upstream Rust sources and unit tests.

The root Cargo patch applies this crate to all OpenVMM consumers. Other OpenVMM
crates remain pinned git dependencies. Cargo metadata was made standalone; the
`nix` dependency gains the `poll` feature.

When the host end of a hybrid vsock connection reads EOF, upstream tells the
guest whether the host also stopped reading (SHUTDOWN with the receive flag)
from the result of the last completed poll. That poll can predate the close:
readiness cached while data arrived lets the next read reach EOF without a new
poll. A host that writes data and then closes its socket is then reported as a
write shutdown, and the receive flag follows only in a later SHUTDOWN or as a
reset up to two seconds later. The runtime's VPN_CONNECT relay depends on the
difference: a full close is an abort and must reset the guest's TCP connection
without first passing on an orderly FIN. Local changes, marked `ya-runtime-vm:`:

- `RelaySocket::is_hung_up` in `src/unix_relay.rs` polls the socket without
  waiting and records POLLHUP or POLLERR, on Linux only. Other platforms return
  the cached state as before.
- `handle_host_data` in `src/connections.rs` sets the receive flag from it.

When updating OpenVMM, compare this copy against the pinned upstream crate and
retain these changes until upstream checks the live state.
