use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, bail};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
};
use tracing::{info, warn};

use crate::{
    server::{ConnectError, Server},
    types::{Destination, DestinationHost},
};

const MAX_CONNECTIONS: usize = 128;
const SOCKS_VERSION: u8 = 5;
const STATUS_GENERAL_FAILURE: u8 = 1;
const STATUS_COMMAND_NOT_SUPPORTED: u8 = 7;
const STATUS_ADDRESS_NOT_SUPPORTED: u8 = 8;

#[derive(Debug)]
pub(crate) struct Socks5Proxy {
    server: Arc<Server>,
    bind: IpAddr,
    port: u16,
}

impl Socks5Proxy {
    pub(crate) fn new(server: Arc<Server>, bind: IpAddr, port: u16) -> Self {
        Self { server, bind, port }
    }

    pub(crate) async fn run(self) -> Result<()> {
        let listener = TcpListener::bind(SocketAddr::new(self.bind, self.port))
            .await
            .with_context(|| format!("binding SOCKS5 listener on {}:{}", self.bind, self.port))?;
        let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        info!(address = %listener.local_addr()?, "SOCKS5 proxy listening");

        loop {
            let (stream, peer) = listener.accept().await?;
            let permit = match permits.clone().try_acquire_owned() {
                Ok(permit) => permit,
                Err(_) => {
                    warn!(peer = %peer, "connection limit reached; refusing SOCKS5 client");
                    drop(stream);
                    continue;
                }
            };

            let server = self.server.clone();
            tokio::spawn(async move {
                let _permit = permit;
                if let Err(error) = Self::handle_connection(stream, server).await {
                    warn!(peer = %peer, error = %error, "SOCKS5 connection ended with an error");
                }
            });
        }
    }

    async fn handle_connection(mut client: TcpStream, server: Arc<Server>) -> Result<()> {
        let destination = tokio::time::timeout(Duration::from_secs(30), async {
            negotiate_no_auth(&mut client).await?;
            read_destination(&mut client).await
        })
        .await
        .context("SOCKS5 handshake timed out")??;

        let upstream_result =
            tokio::time::timeout(Duration::from_secs(30), server.connect_to(&destination)).await;
        let mut upstream = match upstream_result {
            Err(_) => {
                write_reply(&mut client, STATUS_GENERAL_FAILURE).await?;
                bail!("timed out connecting to VPN server");
            }
            Ok(Ok(stream)) => stream,
            Ok(Err(ConnectError::Rejected(reason))) => {
                write_reply(&mut client, STATUS_GENERAL_FAILURE).await?;
                bail!("VPN server rejected destination: {reason}");
            }
            Ok(Err(ConnectError::Failed(error))) => {
                write_reply(&mut client, STATUS_GENERAL_FAILURE).await?;
                return Err(error).context("opening destination through VPN server");
            }
        };

        write_reply(&mut client, 0).await?;
        copy_bidirectional(&mut client, &mut upstream)
            .await
            .context("relaying TCP data through TLS tunnel")?;
        Ok(())
    }
}

async fn negotiate_no_auth(client: &mut TcpStream) -> Result<()> {
    let mut greeting = [0_u8; 2];
    client
        .read_exact(&mut greeting)
        .await
        .context("reading SOCKS5 greeting")?;
    if greeting[0] != SOCKS_VERSION {
        let _ = client.write_all(&[SOCKS_VERSION, 0xff]).await;
        bail!("unsupported SOCKS version {}", greeting[0]);
    }

    let mut methods = vec![0_u8; greeting[1] as usize];
    client
        .read_exact(&mut methods)
        .await
        .context("reading SOCKS5 authentication methods")?;
    if !methods.contains(&0) {
        client.write_all(&[SOCKS_VERSION, 0xff]).await?;
        bail!("SOCKS5 client did not offer no-authentication mode");
    }

    client.write_all(&[SOCKS_VERSION, 0]).await?;
    Ok(())
}

async fn read_destination(client: &mut TcpStream) -> Result<Destination> {
    let mut header = [0_u8; 4];
    client
        .read_exact(&mut header)
        .await
        .context("reading SOCKS5 request")?;
    if header[0] != SOCKS_VERSION || header[2] != 0 {
        write_reply(client, STATUS_GENERAL_FAILURE).await?;
        bail!("invalid SOCKS5 request header");
    }
    if header[1] != 1 {
        write_reply(client, STATUS_COMMAND_NOT_SUPPORTED).await?;
        bail!("only SOCKS5 CONNECT is supported");
    }

    let host = match header[3] {
        1 => {
            let mut octets = [0_u8; 4];
            client
                .read_exact(&mut octets)
                .await
                .context("reading SOCKS5 IPv4 destination")?;
            DestinationHost::Ip(IpAddr::V4(Ipv4Addr::from(octets)))
        }
        3 => {
            let mut length = [0_u8; 1];
            client
                .read_exact(&mut length)
                .await
                .context("reading SOCKS5 domain length")?;
            if length[0] == 0 {
                write_reply(client, STATUS_ADDRESS_NOT_SUPPORTED).await?;
                bail!("SOCKS5 domain destination cannot be empty");
            }
            let mut bytes = vec![0_u8; length[0] as usize];
            client
                .read_exact(&mut bytes)
                .await
                .context("reading SOCKS5 domain destination")?;
            let domain = match String::from_utf8(bytes) {
                Ok(domain) => domain,
                Err(error) => {
                    write_reply(client, STATUS_ADDRESS_NOT_SUPPORTED).await?;
                    return Err(error).context("SOCKS5 domain is not valid UTF-8");
                }
            };
            DestinationHost::Domain(domain)
        }
        4 => {
            let mut octets = [0_u8; 16];
            client
                .read_exact(&mut octets)
                .await
                .context("reading SOCKS5 IPv6 destination")?;
            DestinationHost::Ip(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        _ => {
            write_reply(client, STATUS_ADDRESS_NOT_SUPPORTED).await?;
            bail!("unsupported SOCKS5 address type {}", header[3]);
        }
    };

    let mut port = [0_u8; 2];
    client
        .read_exact(&mut port)
        .await
        .context("reading SOCKS5 destination port")?;
    let port = u16::from_be_bytes(port);
    if port == 0 {
        write_reply(client, STATUS_GENERAL_FAILURE).await?;
        bail!("SOCKS5 destination port cannot be zero");
    }

    Ok(Destination { host, port })
}

async fn write_reply(client: &mut TcpStream, status: u8) -> Result<()> {
    client
        .write_all(&[SOCKS_VERSION, status, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .context("writing SOCKS5 response")
}

#[cfg(test)]
mod tests {
    use std::{
        net::{IpAddr, Ipv4Addr, Ipv6Addr},
        sync::Arc,
        time::Duration,
    };

    use anyhow::{Context, Result};
    use ftls_lib::message::{AddressType, Message, Transport};
    use rcgen::generate_simple_self_signed;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        time::timeout,
    };
    use tokio_rustls::{
        TlsAcceptor,
        rustls::{
            ClientConfig, RootCertStore, ServerConfig,
            pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer},
        },
    };

    use super::{Socks5Proxy, negotiate_no_auth, read_destination};
    use crate::{
        server::{ConnectError, Server},
        types::{Destination, DestinationHost},
    };

    async fn connected_streams() -> Result<(TcpStream, TcpStream)> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let client = TcpStream::connect(address).await?;
        let (server, _) = listener.accept().await?;
        Ok((server, client))
    }

    async fn parse_destination_request(request: &[u8]) -> Result<Destination> {
        let (mut server, mut client) = connected_streams().await?;
        client.write_all(request).await?;
        read_destination(&mut server).await
    }

    async fn assert_rejected_destination(request: &[u8], status: u8) -> Result<()> {
        let (mut server, mut client) = connected_streams().await?;
        client.write_all(request).await?;
        assert!(read_destination(&mut server).await.is_err());

        let mut reply = [0_u8; 10];
        client.read_exact(&mut reply).await?;
        assert_eq!(reply, [5, status, 0, 1, 0, 0, 0, 0, 0, 0]);
        Ok(())
    }

    #[tokio::test]
    async fn socks5_negotiation_accepts_no_auth_and_rejects_invalid_greetings() -> Result<()> {
        let (mut server, mut client) = connected_streams().await?;
        client.write_all(&[5, 2, 2, 0]).await?;
        negotiate_no_auth(&mut server).await?;
        let mut reply = [0_u8; 2];
        client.read_exact(&mut reply).await?;
        assert_eq!(reply, [5, 0]);

        for greeting in [&[4, 1, 0][..], &[5, 1, 2][..]] {
            let (mut server, mut client) = connected_streams().await?;
            client.write_all(greeting).await?;
            assert!(negotiate_no_auth(&mut server).await.is_err());
            client.read_exact(&mut reply).await?;
            assert_eq!(reply, [5, 0xff]);
        }

        Ok(())
    }

    #[tokio::test]
    async fn socks5_parses_ipv4_domain_and_ipv6_destinations() -> Result<()> {
        let ipv4 = parse_destination_request(&[5, 1, 0, 1, 192, 0, 2, 1, 1, 187]).await?;
        assert_eq!(
            ipv4,
            Destination {
                host: DestinationHost::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
                port: 443,
            }
        );

        let domain = parse_destination_request(&[
            5, 1, 0, 3, 11, b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'c', b'o', b'm', 0, 80,
        ])
        .await?;
        assert_eq!(
            domain,
            Destination {
                host: DestinationHost::Domain("example.com".to_owned()),
                port: 80,
            }
        );

        let mut ipv6_request = vec![5, 1, 0, 4];
        ipv6_request.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        ipv6_request.extend_from_slice(&443_u16.to_be_bytes());
        let ipv6 = parse_destination_request(&ipv6_request).await?;
        assert_eq!(
            ipv6,
            Destination {
                host: DestinationHost::Ip(IpAddr::V6(Ipv6Addr::LOCALHOST)),
                port: 443,
            }
        );

        Ok(())
    }

    #[tokio::test]
    async fn socks5_rejects_invalid_requests_with_protocol_statuses() -> Result<()> {
        assert_rejected_destination(&[4, 1, 0, 1, 127, 0, 0, 1, 0, 80], 1).await?;
        assert_rejected_destination(&[5, 2, 0, 1, 127, 0, 0, 1, 0, 80], 7).await?;
        assert_rejected_destination(&[5, 1, 0, 5], 8).await?;
        assert_rejected_destination(&[5, 1, 0, 3, 0], 8).await?;
        assert_rejected_destination(&[5, 1, 0, 3, 1, 0xff], 8).await?;
        assert_rejected_destination(&[5, 1, 0, 1, 127, 0, 0, 1, 0, 0], 1).await?;
        Ok(())
    }

    #[tokio::test]
    async fn rejects_untrusted_tls_server_certificate() -> Result<()> {
        let certified_key = generate_simple_self_signed(["localhost".to_owned()])?;
        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certified_key.signing_key.serialize_der(),
        ));
        let tls_server_config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![certified_key.cert.der().clone()], private_key)?;
        let tls_acceptor = TlsAcceptor::from(Arc::new(tls_server_config));

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let server_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await?;
            assert!(tls_acceptor.accept(tcp).await.is_err());
            Result::<()>::Ok(())
        });
        let client_config = ClientConfig::builder()
            .with_root_certificates(RootCertStore::empty())
            .with_no_client_auth();
        let server = Server::new("localhost".to_owned(), port, client_config)?;
        let destination = Destination {
            host: DestinationHost::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            port: 80,
        };

        assert!(matches!(
            server.connect_to(&destination).await,
            Err(ConnectError::Failed(_))
        ));
        server_task.await??;
        Ok(())
    }

    #[tokio::test]
    async fn socks5_connect_relays_over_verified_tls() -> Result<()> {
        let certified_key = generate_simple_self_signed(["localhost".to_owned()])?;
        let certificate = certified_key.cert.der().clone();
        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certified_key.signing_key.serialize_der(),
        ));
        let tls_server_config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.clone()], private_key)?;
        let tls_acceptor = TlsAcceptor::from(Arc::new(tls_server_config));
        let mut roots = RootCertStore::empty();
        roots.add(certificate)?;
        let tls_client_config = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();

        let tunnel_listener = TcpListener::bind("127.0.0.1:0").await?;
        let tunnel_port = tunnel_listener.local_addr()?.port();
        let tunnel_task = tokio::spawn(async move {
            let (tcp, _) = tunnel_listener.accept().await?;
            let mut tls = tls_acceptor.accept(tcp).await?;
            assert_eq!(
                Message::from_async_io(&mut tls).await?,
                Message::Hello {
                    version: [0, 1, 0],
                    transport: Transport::SOCKS,
                }
            );
            assert_eq!(
                Message::from_async_io(&mut tls).await?,
                Message::Destination(AddressType::DOMAIN, "example.com".to_owned(), 80)
            );
            tls.write_all(&Message::Start.to_bytes()?).await?;
            let mut payload = [0_u8; 4];
            tls.read_exact(&mut payload).await?;
            tls.write_all(&payload).await?;
            tls.shutdown().await?;
            Result::<()>::Ok(())
        });

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await?;
        let proxy_address = proxy_listener.local_addr()?;
        let server = Arc::new(Server::new(
            "localhost".to_owned(),
            tunnel_port,
            tls_client_config,
        )?);
        let proxy_task = tokio::spawn(async move {
            let (stream, _) = proxy_listener.accept().await?;
            Socks5Proxy::handle_connection(stream, server).await
        });

        timeout(Duration::from_secs(5), async {
            let mut client = tokio::net::TcpStream::connect(proxy_address).await?;
            client.write_all(&[5, 1, 0]).await?;
            let mut method = [0_u8; 2];
            client.read_exact(&mut method).await?;
            assert_eq!(method, [5, 0]);

            let mut request = vec![5, 1, 0, 3, 11];
            request.extend_from_slice(b"example.com");
            request.extend_from_slice(&80_u16.to_be_bytes());
            client.write_all(&request).await?;
            let mut reply = [0_u8; 10];
            client.read_exact(&mut reply).await?;
            assert_eq!(reply[0..2], [5, 0]);

            client.write_all(b"ping").await?;
            let mut echoed = [0_u8; 4];
            client.read_exact(&mut echoed).await?;
            assert_eq!(&echoed, b"ping");
            drop(client);

            proxy_task.await??;
            tunnel_task.await??;
            Result::<()>::Ok(())
        })
        .await
        .context("SOCKS5 TLS forwarding test timed out")??;

        Ok(())
    }
}
