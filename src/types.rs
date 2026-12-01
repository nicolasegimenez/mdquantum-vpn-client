use std::net::IpAddr;

use anyhow::{Result, bail};
use ftls_lib::message::{AddressType, Message, Transport};

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum DestinationHost {
    Ip(IpAddr),
    Domain(String),
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Destination {
    pub(crate) host: DestinationHost,
    pub(crate) port: u16,
}

impl Destination {
    pub(crate) fn open_messages(&self) -> Result<[Message; 2]> {
        if self.port == 0 {
            bail!("destination port cannot be zero");
        }

        let (address_type, address) = match &self.host {
            DestinationHost::Ip(IpAddr::V4(address)) => (AddressType::IP, address.to_string()),
            DestinationHost::Domain(domain) => {
                let bytes = domain.as_bytes();
                if bytes.is_empty() || bytes.len() > u8::MAX as usize {
                    bail!("domain must contain between 1 and 255 bytes");
                }
                (AddressType::DOMAIN, domain.clone())
            }
            DestinationHost::Ip(IpAddr::V6(address)) => (AddressType::IP, address.to_string()),
        };

        Ok([
            Message::Hello {
                version: [0, 1, 0],
                transport: Transport::SOCKS,
            },
            Message::Destination(address_type, address, self.port),
        ])
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use ftls_lib::message::{AddressType, Message, Transport};

    use super::{Destination, DestinationHost};

    #[test]
    fn encodes_ftls_handshake_and_domain_or_ip_destinations() {
        let domain = Destination {
            host: DestinationHost::Domain("example.com".to_owned()),
            port: 443,
        };
        assert_eq!(
            domain.open_messages().unwrap(),
            [
                Message::Hello {
                    version: [0, 1, 0],
                    transport: Transport::SOCKS,
                },
                Message::Destination(AddressType::DOMAIN, "example.com".to_owned(), 443),
            ]
        );

        let ipv4 = Destination {
            host: DestinationHost::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
            port: 80,
        };
        assert_eq!(
            ipv4.open_messages().unwrap()[1],
            Message::Destination(AddressType::IP, "192.0.2.1".to_owned(), 80)
        );

        let ipv6 = Destination {
            host: DestinationHost::Ip(IpAddr::V6(Ipv6Addr::LOCALHOST)),
            port: 80,
        };
        assert_eq!(
            ipv6.open_messages().unwrap()[1],
            Message::Destination(AddressType::IP, "::1".to_owned(), 80)
        );
    }

    #[test]
    fn rejects_invalid_destination_fields() {
        let empty_domain = Destination {
            host: DestinationHost::Domain(String::new()),
            port: 80,
        };
        let long_domain = Destination {
            host: DestinationHost::Domain("a".repeat(256)),
            port: 80,
        };
        let zero_port = Destination {
            host: DestinationHost::Ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            port: 0,
        };

        assert!(empty_domain.open_messages().is_err());
        assert!(long_domain.open_messages().is_err());
        assert!(zero_port.open_messages().is_err());
    }
}
