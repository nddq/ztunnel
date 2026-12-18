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

//! A client for a SPIFFE Broker Endpoint.
//!
//! In SPIFFE, a provider, such as a SPIRE agent, gives SVIDs to workloads. An SVID is the document
//! that proves the SPIFFE ID of a workload, for example an X.509 certificate. A broker is a
//! component that gets the SVIDs of other workloads from the provider. ztunnel is a broker,
//! because it holds the certificates of the workloads on its node.
//!
//! The provider serves brokers on the SPIFFE Broker Endpoint, with the SPIFFE Broker API:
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

// The time limit for a connection attempt, which includes the TLS handshake.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// A gRPC client for the SPIFFE Broker API. It adds the `broker.spiffe.io` header to each request,
/// because a Broker Endpoint rejects a request that does not have this header.
pub type Client = ApiClient<InterceptedService<Channel, SecurityHeader>>;

/// Returns a gRPC client for the SPIFFE Broker Endpoint at the Unix socket `socket`.
///
/// A SPIFFE provider, such as a SPIRE agent, serves the Broker Endpoint. The endpoint requires
/// mutual TLS: ztunnel and the provider each present a certificate, and each verifies the
/// certificate of the other.
///
/// Call this function in a Tokio runtime, or it panics. The function does not connect, so the
/// caller can call it before the socket exists. The returned client connects when the caller
/// sends the first request, and connects again for a later request if the connection ended. An
/// attempt to connect, with the TLS handshake, has a time limit of 5 seconds. If the attempt
/// fails, the request fails.
///
/// `certificate` returns the certificate that ztunnel presents to the provider, and a set of roots.
/// The returned client calls `certificate` each time it connects, because the certificate rotates.
/// It accepts the certificate of the provider only if that certificate chains up to one of the
/// roots. `certificate` must return only the roots of the trust domain of the provider. If it also
/// returns a root of a different trust domain, the owner of that root can act as the provider.
///
/// `provider` is the SPIFFE ID that the client expects in the certificate of the provider. The
/// providers on different nodes can have different IDs, so the client also accepts an ID that
/// starts with `provider` and then a `/`. For example, if `provider` is `spiffe://td/spire/agent`:
///
/// - The client accepts `spiffe://td/spire/agent/k8s_psat/cluster/node`.
/// - The client rejects `spiffe://td/spire/agents`.
///
/// `provider` must have a path. If `provider` is only a trust domain, such as `spiffe://td`, the
/// client rejects each ID.
pub fn client<F>(certificate: F, socket: PathBuf, provider: SpiffeId) -> Client
where
    F: Fn() -> Result<WorkloadCertificate, BoxError> + Send + 'static,
{
    // The connector ignores this URI. tonic uses it only for the `:scheme` and `:authority`
    // headers of each request.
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
    use std::time::SystemTime;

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
    use crate::tls::mock::{
        TEST_ROOT, TEST_ROOT2_KEY, TestIdentity, generate_test_certs, generate_test_certs_with_root,
    };

    const ZTUNNEL: &str = "spiffe://td/ns/istio-system/sa/ztunnel";
    const AGENT: &str = "spiffe://td/spire/agent/k8s_psat/cluster/node";
    const AGENTS: &str = "spiffe://td/spire/agent";

    fn certs(id: &str) -> WorkloadCertificate {
        let id = TestIdentity::Uris(vec![id.to_string()]);
        generate_test_certs(&id, Duration::ZERO, Duration::from_secs(60))
    }

    // The leaf of each certificate that `certificate` returned.
    type Leaves = Arc<Mutex<Vec<Vec<u8>>>>;

    // Returns a function that makes a new certificate for ztunnel at each call.
    fn certificate() -> (
        impl Fn() -> Result<WorkloadCertificate, BoxError> + Send,
        Leaves,
    ) {
        let leaves = Leaves::default();
        let made = leaves.clone();
        let certificate = move || {
            let certs = certs(ZTUNNEL);
            made.lock().unwrap().push(certs.cert.der.to_vec());
            Ok(certs)
        };
        (certificate, leaves)
    }

    // A provider that sends one empty message for each subscription.
    struct Provider;

    #[async_trait::async_trait]
    impl Api for Provider {
        async fn subscribe_to_x509svid(
            &self,
            request: Request<SubscribeToX509svidRequest>,
        ) -> Result<Response<BoxStream<SubscribeToX509svidResponse>>, Status> {
            // A Broker Endpoint rejects a request that does not have the security header.
            if request.metadata().get("broker.spiffe.io") != Some(&"true".parse().unwrap()) {
                return Err(Status::invalid_argument("no security header"));
            }
            let message = SubscribeToX509svidResponse::default();
            Ok(Response::new(Box::pin(tokio_stream::once(Ok(message)))))
        }
    }

    // A Broker Endpoint on a Unix socket in a temporary directory.
    struct Server {
        socket: PathBuf,
        // The leaf certificate of each client that completed a TLS handshake.
        clients: mpsc::UnboundedReceiver<Vec<u8>>,
        // Each connection ends when the test sends on this channel.
        close: broadcast::Sender<()>,
        _dir: tempfile::TempDir,
    }

    // Starts a provider that has the certificate `certs`.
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

    // Subscribes and reads the one message that the provider sends.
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
    async fn client_connects_with_mutual_tls_and_the_security_header() {
        let (certificate, leaves) = certificate();
        let mut server = server(certs(AGENT));
        let mut client = client(certificate, server.socket.clone(), id(AGENTS));

        // The provider rejects a request that does not have the security header.
        subscribe(&mut client).await.unwrap();
        let seen = server.clients.recv().await.unwrap();
        assert_eq!(*leaves.lock().unwrap(), [seen]);
    }

    #[tokio::test]
    async fn client_rejects_a_provider_that_is_not_below_the_expected_id() {
        let server = server(certs("spiffe://td/ns/default/sa/workload"));
        let mut client = client(certificate().0, server.socket.clone(), id(AGENTS));

        let err = subscribe(&mut client).await.unwrap_err();
        assert_eq!(err.code(), Code::Unavailable);
        let want = "identity verification error: peer did not present exactly one SPIFFE ID \
            matching (spiffe://td/spire/agent or an ID under it), \
            got spiffe://td/ns/default/sa/workload";
        assert!(err.message().contains(want), "{err}");
    }

    #[tokio::test]
    async fn client_rejects_a_provider_certificate_from_a_different_root() {
        // The provider has the expected SPIFFE ID and trusts the root of ztunnel, but a second
        // root signed its certificate.
        let now = SystemTime::now();
        let (key, cert) = generate_test_certs_with_root(
            &TestIdentity::Uris(vec![AGENT.to_string()]),
            now,
            now + Duration::from_secs(60),
            None,
            TEST_ROOT2_KEY,
        );
        let certs =
            WorkloadCertificate::new(key.as_bytes(), cert.as_bytes(), vec![TEST_ROOT]).unwrap();
        let server = server(certs);
        let mut client = client(certificate().0, server.socket.clone(), id(AGENTS));

        let err = subscribe(&mut client).await.unwrap_err();
        assert_eq!(err.code(), Code::Unavailable);
        assert!(err.message().contains("BadSignature"), "{err}");
    }

    #[tokio::test]
    async fn client_gets_the_certificate_again_for_each_connection() {
        let (certificate, leaves) = certificate();
        let mut server = server(certs(AGENT));
        let mut client = client(certificate, server.socket.clone(), id(AGENTS));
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
        assert_ne!(first, second);
        assert_eq!(*leaves.lock().unwrap(), [first, second]);
    }

    #[tokio::test(start_paused = true)]
    async fn client_stops_a_connection_attempt_at_the_connect_timeout() {
        // This listener does not accept a connection, so the TLS handshake does not end.
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("broker.sock");
        let _listener = UnixListener::bind(&socket).unwrap();
        let mut client = client(certificate().0, socket, id(AGENTS));

        let start = tokio::time::Instant::now();
        let err = tokio::time::timeout(CONNECT_TIMEOUT * 2, subscribe(&mut client))
            .await
            .expect("the connection attempt ends")
            .unwrap_err();
        assert_eq!(err.code(), Code::Unavailable, "{err}");
        assert_eq!(start.elapsed(), CONNECT_TIMEOUT);
    }
}
