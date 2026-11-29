use std::net::IpAddr;

use anyhow::{Result, bail};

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
    pub(crate) fn encode_open_request(&self) -> Result<Vec<u8>> {
        if self.port == 0 {
            bail!("destination port cannot be zero");
        }

        let mut request = b"PQVPN\x01\x01".to_vec();
        match &self.host {
            DestinationHost::Ip(IpAddr::V4(address)) => {
                request.push(1);
                request.extend_from_slice(&address.octets());
            }
            DestinationHost::Domain(domain) => {
                let bytes = domain.as_bytes();
                if bytes.is_empty() || bytes.len() > u8::MAX as usize {
                    bail!("domain must contain between 1 and 255 bytes");
                }
                request.push(3);
                request.push(bytes.len() as u8);
                request.extend_from_slice(bytes);
            }
            DestinationHost::Ip(IpAddr::V6(address)) => {
                request.push(4);
                request.extend_from_slice(&address.octets());
            }
        }
        request.extend_from_slice(&self.port.to_be_bytes());
        Ok(request)
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::{Destination, DestinationHost};

    #[test]
    fn encodes_domain_and_ip_destinations_in_socks_address_format() {
        let domain = Destination {
            host: DestinationHost::Domain("example.com".to_owned()),
            port: 443,
        };
        assert_eq!(
            domain.encode_open_request().unwrap(),
            b"PQVPN\x01\x01\x03\x0bexample.com\x01\xbb"
        );

        let ipv4 = Destination {
            host: DestinationHost::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
            port: 80,
        };
        assert_eq!(
            ipv4.encode_open_request().unwrap(),
            b"PQVPN\x01\x01\x01\xc0\x00\x02\x01\x00\x50"
        );

        let ipv6 = Destination {
            host: DestinationHost::Ip(IpAddr::V6(Ipv6Addr::LOCALHOST)),
            port: 80,
        };
        assert_eq!(ipv6.encode_open_request().unwrap()[7], 4);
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

        assert!(empty_domain.encode_open_request().is_err());
        assert!(long_domain.encode_open_request().is_err());
        assert!(zero_port.encode_open_request().is_err());
    }
}
