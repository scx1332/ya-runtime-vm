//! Messages between the two runtime API versions in this executable.
//!
//! The ExeUnit uses runtime API 0.7 (`ya_runtime_api`), the runtime's SDK
//! 0.6 (`ya_runtime_sdk::runtime_api`). Both are generated from the same
//! `runtime.proto`, so a message has the same fields in both; these functions
//! copy them one by one.

use ya_runtime_api::server as exe;
use ya_runtime_sdk::runtime_api::deploy::ContainerEndpoint;
use ya_runtime_sdk::runtime_api::server as sdk;

pub fn run_process(run: exe::RunProcess) -> sdk::RunProcess {
    sdk::RunProcess {
        bin: run.bin,
        args: run.args,
        work_dir: run.work_dir,
        stdout: run.stdout.map(output),
        stderr: run.stderr.map(output),
    }
}

fn output(output: exe::proto::Output) -> sdk::proto::Output {
    use exe::proto::output::Type as Exe;
    use sdk::proto::output::Type as Sdk;

    sdk::proto::Output {
        r#type: output.r#type.map(|kind| match kind {
            Exe::AtEnd(size) => Sdk::AtEnd(size),
        }),
    }
}

pub fn kill_process(kill: exe::KillProcess) -> sdk::KillProcess {
    sdk::KillProcess {
        pid: kill.pid,
        signal: kill.signal,
    }
}

pub fn create_network(network: exe::CreateNetwork) -> sdk::CreateNetwork {
    sdk::CreateNetwork {
        networks: network
            .networks
            .into_iter()
            .map(|net| sdk::Network {
                addr: net.addr,
                gateway: net.gateway,
                mask: net.mask,
                if_addr: net.if_addr,
            })
            .collect(),
        hosts: network.hosts,
        interface: network.interface,
    }
}

/// The response to `CreateNetwork`, as the SDK's server builds it: a TCP
/// listener endpoint is not reported.
pub fn create_network_resp(endpoint: &ContainerEndpoint) -> exe::CreateNetworkResp {
    use exe::NetworkEndpoint as Endpoint;

    exe::CreateNetworkResp {
        endpoint: match endpoint {
            ContainerEndpoint::UnixStream(_) => Some(Endpoint::UnixStream(endpoint.to_string())),
            ContainerEndpoint::UnixDatagram(_) => {
                Some(Endpoint::UnixDatagram(endpoint.to_string()))
            }
            ContainerEndpoint::UdpDatagram(_) => Some(Endpoint::UdpDatagram(endpoint.to_string())),
            ContainerEndpoint::TcpStream(_) => Some(Endpoint::TcpStream(endpoint.to_string())),
            _ => None,
        },
    }
}

pub fn error(error: sdk::ErrorResponse) -> exe::ErrorResponse {
    exe::ErrorResponse {
        code: error.code,
        message: error.message,
        context: error.context,
    }
}

pub fn process_status(status: sdk::ProcessStatus) -> exe::ProcessStatus {
    exe::ProcessStatus {
        pid: status.pid,
        running: status.running,
        return_code: status.return_code,
        stdout: status.stdout,
        stderr: status.stderr,
    }
}

pub fn runtime_status(status: sdk::RuntimeStatus) -> exe::RuntimeStatus {
    use exe::RuntimeStatusKind as Exe;
    use sdk::RuntimeStatusKind as Sdk;

    exe::RuntimeStatus {
        kind: status.kind.map(|kind| match kind {
            Sdk::State(state) => Exe::State(exe::RuntimeState {
                name: state.name,
                value: state.value,
            }),
            Sdk::Counter(counter) => Exe::Counter(exe::RuntimeCounter {
                name: counter.name,
                value: counter.value,
            }),
        }),
    }
}

#[cfg(test)]
mod tests {
    //! Each conversion must give what the other version decodes from the
    //! message's encoding, as a runtime binary's peer would.

    use super::*;
    use prost::Message;
    use std::collections::HashMap;

    fn reencode<From: Message, To: Message + Default>(message: &From) -> To {
        To::decode(message.encode_to_vec().as_slice()).unwrap()
    }

    #[test]
    fn requests() {
        let run = exe::RunProcess {
            bin: "/bin/sh".into(),
            args: vec!["sh".into(), "-c".into(), "echo".into()],
            work_dir: "/tmp".into(),
            stdout: Some(exe::proto::Output {
                r#type: Some(exe::proto::output::Type::AtEnd(4096)),
            }),
            stderr: Some(exe::proto::Output { r#type: None }),
        };
        assert_eq!(run_process(run.clone()), reencode(&run));

        let kill = exe::KillProcess { pid: 7, signal: 9 };
        assert_eq!(kill_process(kill.clone()), reencode(&kill));

        let network = exe::CreateNetwork {
            networks: vec![exe::Network {
                addr: "10.0.0.0".into(),
                gateway: "10.0.0.1".into(),
                mask: "255.255.255.0".into(),
                if_addr: "10.0.0.2".into(),
            }],
            hosts: HashMap::from([("10.0.0.3".into(), "peer".into())]),
            interface: exe::NetworkInterface::Inet as i32,
        };
        assert_eq!(create_network(network.clone()), reencode(&network));
    }

    #[test]
    fn responses_and_events() {
        let error_response = sdk::ErrorResponse {
            code: sdk::ErrorCode::BadRequest as i32,
            message: "message".into(),
            context: HashMap::from([("key".into(), "value".into())]),
        };
        assert_eq!(error(error_response.clone()), reencode(&error_response));

        let status = sdk::ProcessStatus {
            pid: 3,
            running: true,
            return_code: -1,
            stdout: b"out".to_vec(),
            stderr: b"err".to_vec(),
        };
        assert_eq!(process_status(status.clone()), reencode(&status));

        for kind in [
            sdk::RuntimeStatusKind::State(sdk::RuntimeState {
                name: "state".into(),
                value: b"{}".to_vec(),
            }),
            sdk::RuntimeStatusKind::Counter(sdk::RuntimeCounter {
                name: "counter".into(),
                value: 1.5,
            }),
        ] {
            let status = sdk::RuntimeStatus { kind: Some(kind) };
            assert_eq!(runtime_status(status.clone()), reencode(&status));
        }
    }

    #[test]
    fn network_endpoints() {
        let addr = "127.0.0.1:1".parse().unwrap();
        for (endpoint, expected) in [
            (
                ContainerEndpoint::UnixStream("/a".into()),
                Some(exe::NetworkEndpoint::UnixStream("/a".into())),
            ),
            (
                ContainerEndpoint::UnixDatagram("/b".into()),
                Some(exe::NetworkEndpoint::UnixDatagram("/b".into())),
            ),
            (
                ContainerEndpoint::UdpDatagram(addr),
                Some(exe::NetworkEndpoint::UdpDatagram("127.0.0.1:1".into())),
            ),
            (
                ContainerEndpoint::TcpStream(addr),
                Some(exe::NetworkEndpoint::TcpStream("127.0.0.1:1".into())),
            ),
            (ContainerEndpoint::TcpListener(addr), None),
        ] {
            assert_eq!(create_network_resp(&endpoint).endpoint, expected);
        }
    }
}
