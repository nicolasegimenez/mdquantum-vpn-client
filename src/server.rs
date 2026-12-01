use std::{fmt, sync::Arc};

use anyhow::{Context, Error, Result, anyhow};
use ftls_lib::message::Message;
use tokio::{io::AsyncWriteExt, net::TcpStream};
use tokio_rustls::{
    TlsConnector,
    client::TlsStream,
    rustls::{ClientConfig, pki_types::ServerName},
};
use tracing::debug;

use crate::types::Destination;

#[derive(Debug)]
pub(crate) enum ConnectError {
    Failed(Error),
    Rejected(String),
}

impl fmt::Display for ConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Failed(error) => write!(f, "{error:#}"),
            Self::Rejected(reason) => write!(f, "VPN server rejected the destination: {reason}"),
        }
    }
}

#[derive(Debug)]
pub(crate) struct Server {
    domain: String,
    port: u16,
    dns_name: ServerName<'static>,
    client_config: Arc<ClientConfig>,
}

impl Server {
    pub(crate) fn new(domain: String, port: u16, client_config: ClientConfig) -> Result<Self> {
        Ok(Self {
            dns_name: ServerName::try_from(domain.clone())?,
            domain,
            port,
            client_config: Arc::new(client_config),
        })
    }

    pub(crate) async fn connect_to(
        &self,
        destination: &Destination,
    ) -> std::result::Result<TlsStream<TcpStream>, ConnectError> {
        let tcp = TcpStream::connect((self.domain.as_str(), self.port))
            .await
            .with_context(|| format!("connecting to VPN server {}:{}", self.domain, self.port))
            .map_err(ConnectError::Failed)?;

        let connector = TlsConnector::from(self.client_config.clone());
        let mut tls = connector
            .connect(self.dns_name.clone(), tcp)
            .await
            .with_context(|| format!("establishing TLS with {}", self.domain))
            .map_err(ConnectError::Failed)?;

        for message in destination.open_messages().map_err(ConnectError::Failed)? {
            tls.write_all(&message.to_bytes().map_err(ConnectError::Failed)?)
                .await
                .context("sending destination request to VPN server")
                .map_err(ConnectError::Failed)?;
        }

        let response = Message::from_async_io(&mut tls)
            .await
            .context("reading destination response from VPN server")
            .map_err(ConnectError::Failed)?;
        match response {
            Message::Start => {}
            Message::Error(reason) => return Err(ConnectError::Rejected(reason)),
            other => {
                return Err(ConnectError::Failed(anyhow!(
                    "unexpected response from VPN server: {other:?}"
                )));
            }
        }

        debug!(destination = ?destination, "VPN server accepted TCP destination");
        Ok(tls)
    }
}
