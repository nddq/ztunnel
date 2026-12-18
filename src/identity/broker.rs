// Copyright Istio Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! A client for a SPIFFE Broker Endpoint. Through this endpoint, ztunnel can get the certificates
//! of the workloads on its node from a SPIFFE provider, such as a SPIRE agent:
//! <https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE_Broker_Endpoint.md>

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use spiffe::SpiffeId;
use spiffe::broker_api::SecurityHeader;
use spiffe::broker_api::pb::spiffe::broker::api_client::ApiClient;
use tokio::net::UnixStream;
use tonic::service::interceptor::InterceptedService;
use tonic::transport::{Channel, Endpoint, Uri};
use tower::BoxError;

use crate::tls::{ServerIdentityMatch, WorkloadCertificate};

// This time includes the TLS handshake.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// The gRPC client. `SecurityHeader` adds the `broker.spiffe.io` header that each request needs.
pub type Client = ApiClient<InterceptedService<Channel, SecurityHeader>>;

/// Returns a gRPC client for the SPIFFE Broker Endpoint at the Unix socket `socket`. The client
/// connects with mutual TLS when a request needs a connection.
///
/// The client calls `certificate` for each connection, to get the current certificate of ztunnel
/// and the root CAs of the provider.
///
/// `provider` is the SPIFFE ID of the provider, or a prefix of it: `spiffe://td/spire/agent`
/// accepts each SPIRE agent in `td`. See [`ServerIdentityMatch::SpiffeIdPrefix`] for the rule.
pub fn client<F>(certificate: F, socket: PathBuf, provider: SpiffeId) -> Client
where
    F: Fn() -> Result<WorkloadCertificate, BoxError> + Send + 'static,
{
    // tonic needs a URI, but the connector ignores it.
    let channel = Endpoint::from_static("http://localhost").connect_with_connector_lazy(
        tower::service_fn(move |_: Uri| {
            let identity = ServerIdentityMatch::SpiffeIdPrefix(provider.clone());
            let tls = certificate().and_then(|c| Ok(c.client_config(identity, None)?));
            let socket = socket.clone();
            async move {
                let tls = Arc::new(tls?);
                let connect = async {
                    let stream = UnixStream::connect(socket).await?;
                    // The verifier checks the SPIFFE ID of the provider, not this name.
                    let name = ServerName::IpAddress(std::net::Ipv4Addr::UNSPECIFIED.into());
                    tokio_rustls::TlsConnector::from(tls)
                        .connect(name, stream)
                        .await
                };
                let stream = tokio::time::timeout(CONNECT_TIMEOUT, connect).await??;
                Ok::<_, BoxError>(TokioIo::new(stream))
            }
        }),
    );
    ApiClient::with_interceptor(channel, SecurityHeader::new())
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    use hyper_util::service::TowerToHyperService;
    use spiffe::broker_api::pb::spiffe::broker::api_server::{Api, ApiServer};
    use spiffe::broker_api::pb::spiffe::broker::{
        SubscribeToX509svidRequest, SubscribeToX509svidResponse,
    };
    use tokio::net::UnixListener;
    use tokio::sync::{broadcast, mpsc};
    use tonic::codegen::BoxStream;
    use tonic::{Code, Request, Response, Status};

    use super::*;
    use crate::tls::mock::{TestIdentity, generate_test_certs};

    const ZTUNNEL: &str = "spiffe://td/ns/istio-system/sa/ztunnel";
    const AGENT: &str = "spiffe://td/spire/agent/k8s_psat/cluster/node";
    const AGENTS: &str = "spiffe://td/spire/agent";

    fn certs(id: &str) -> WorkloadCertificate {
        let id = TestIdentity::Uris(vec![id.to_string()]);
        generate_test_certs(&id, Duration::ZERO, Duration::from_secs(60))
    }

    struct Provider;

    #[async_trait::async_trait]
    impl Api for Provider {
        async fn subscribe_to_x509svid(
            &self,
            request: Request<SubscribeToX509svidRequest>,
        ) -> Result<Response<BoxStream<SubscribeToX509svidResponse>>, Status> {
            if request.metadata().get("broker.spiffe.io") != Some(&"true".parse().unwrap()) {
                return Err(Status::invalid_argument("no security header"));
            }
            let message = SubscribeToX509svidResponse::default();
            Ok(Response::new(Box::pin(tokio_stream::once(Ok(message)))))
        }
    }

    struct Server {
        socket: PathBuf,
        // The leaf certificate of each client that completed a TLS handshake.
        clients: mpsc::UnboundedReceiver<Vec<u8>>,
        // Each connection ends when the test sends on this channel.
        close: broadcast::Sender<()>,
        _dir: tempfile::TempDir,
    }

    fn server(certs: WorkloadCertificate) -> Server {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("broker.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let tls = Arc::new(certs.server_config(None).unwrap());
        let acceptor = tokio_rustls::TlsAcceptor::from(tls);
        let (clients_tx, clients) = mpsc::unbounded_channel();
        let (close, _) = broadcast::channel(1);
        let closed = close.clone();
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let Ok(stream) = acceptor.accept(stream).await else {
                    continue;
                };
                let leaf = &stream.get_ref().1.peer_certificates().unwrap()[0];
                clients_tx.send(leaf.to_vec()).unwrap();
                let mut closed = closed.subscribe();
                tokio::spawn(async move {
                    let service = TowerToHyperService::new(ApiServer::new(Provider));
                    let connection = crate::hyper_util::http2_server()
                        .serve_connection(TokioIo::new(stream), service);
                    tokio::select! {
                        _ = connection => {},
                        _ = closed.recv() => {},
                    }
                });
            }
        });
        Server {
            socket,
            clients,
            close,
            _dir: dir,
        }
    }

    async fn subscribe(client: &mut Client) -> Result<(), Status> {
        let request = SubscribeToX509svidRequest::default();
        let mut stream = client.subscribe_to_x509svid(request).await?.into_inner();
        stream.message().await?.expect("one message");
        Ok(())
    }

    fn id(s: &str) -> SpiffeId {
        SpiffeId::new(s).unwrap()
    }

    #[tokio::test]
    async fn client_rejects_a_provider_that_is_not_below_the_expected_id() {
        let server = server(certs("spiffe://td/ns/default/sa/workload"));
        let mut client = client(|| Ok(certs(ZTUNNEL)), server.socket.clone(), id(AGENTS));

        let err = subscribe(&mut client).await.unwrap_err();
        assert!(err.message().contains("exactly one SPIFFE ID"), "{err}");
    }

    #[tokio::test]
    async fn client_recovers_after_a_failed_connection_attempt() {
        let server = server(certs(AGENT));
        let ready = Arc::new(AtomicBool::new(false));
        let is_ready = ready.clone();
        let certificate = move || match is_ready.load(Ordering::Relaxed) {
            true => Ok(certs(ZTUNNEL)),
            false => Err("no certificate".into()),
        };
        let mut client = client(certificate, server.socket.clone(), id(AGENTS));

        let err = subscribe(&mut client).await.unwrap_err();
        assert_eq!(err.message(), "no certificate");
        ready.store(true, Ordering::Relaxed);
        subscribe(&mut client).await.unwrap();
    }

    #[tokio::test]
    async fn client_gets_the_certificate_again_for_each_connection() {
        let leaves = Arc::new(Mutex::new(Vec::new()));
        let made = leaves.clone();
        let certificate = move || {
            let certs = certs(ZTUNNEL);
            made.lock().unwrap().push(certs.cert.der.to_vec());
            Ok(certs)
        };
        let mut server = server(certs(AGENT));
        let mut client = client(certificate, server.socket.clone(), id(AGENTS));
        // `Provider` rejects a request that does not have the security header.
        subscribe(&mut client).await.unwrap();
        let first = server.clients.recv().await.unwrap();

        server.close.send(()).unwrap();
        // A request can fail only before the provider accepts the new connection.
        let connect_again = async {
            while let Err(err) = subscribe(&mut client).await {
                assert!(server.clients.is_empty(), "{err}");
            }
        };
        tokio::time::timeout(Duration::from_secs(5), connect_again)
            .await
            .unwrap();
        // The provider recorded the new connection before it answered the request.
        let second = server.clients.try_recv().unwrap();
        assert_eq!(*leaves.lock().unwrap(), [first, second]);
    }

    #[tokio::test(start_paused = true)]
    async fn client_stops_a_connection_attempt_at_the_connect_timeout() {
        // This listener does not accept a connection, so the TLS handshake does not end.
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("broker.sock");
        let _listener = UnixListener::bind(&socket).unwrap();
        let mut client = client(|| Ok(certs(ZTUNNEL)), socket, id(AGENTS));

        let start = tokio::time::Instant::now();
        let err = tokio::time::timeout(CONNECT_TIMEOUT * 2, subscribe(&mut client))
            .await
            .expect("the connection attempt ends")
            .unwrap_err();
        assert_eq!(err.code(), Code::Unavailable, "{err}");
        assert_eq!(start.elapsed(), CONNECT_TIMEOUT);
    }
}
