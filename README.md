# Post-Quantum VPN Client (Prototype)

A Rust client prototype that exposes a local SOCKS5 TCP `CONNECT` proxy and forwards connections over TLS 1.3 to a compatible server. It is not a complete VPN: there is no server implementation or system-wide TUN routing yet.

**By [MDQuantum](https://mdquantum.xyz)**

## Why Post-Quantum?

The client prefers a hybrid post-quantum TLS key-exchange group when supported by both ends of the connection. This does not by itself make the whole project a post-quantum VPN: the server must support the same TLS group, and this prototype does not implement a server or post-quantum authentication.

## How It Works

The client uses **TLS 1.3** through `rustls` and its default `aws-lc-rs` cryptographic backend. It offers the hybrid key-exchange group described below first; the negotiated group depends on server support. TLS protects the connection to the server, while the application protocol carries a TCP destination request and then relays bytes.

### Cryptographic Approach

The hybrid key exchange **X25519MLKEM768** combines:

- **X25519** — A well-proven classical key exchange algorithm
- **ML-KEM-768** (CRYSTALS-Kyber) — NIST's post-quantum key encapsulation mechanism (FIPS 203)

This is a hybrid key exchange combining classical and post-quantum key material. The security of a real connection depends on the group actually negotiated and on the server's TLS configuration; merely compiling this client does not establish post-quantum protection.

> **Note**: The `rustls` default backend is `aws-lc-rs`, which natively supports X25519MLKEM768. No separate post-quantum crates are needed.

### Transport Security Notes

- The client prefers `X25519MLKEM768`, which combines X25519 and ML-KEM-768 (FIPS 203), but the server must support it for that group to be negotiated.
- TLS 1.3 provides encrypted, integrity-protected transport after a successful handshake and certificate verification.
- These properties do not cover a compatible server, user/device authentication, DNS leaks, or system-wide traffic routing; those are not implemented by this client prototype.

### Future Cryptographic Extensions

For additional crypto-agility, the project may integrate:

- **ML-DSA (CRYSTALS-Dilithium)** — Post-quantum digital signatures (FIPS 204)
- **SLH-DSA (SPHINCS+)** — Hash-based signatures (FIPS 205)

## Architecture

```
┌────────────────────┐     SOCKS5 CONNECT      ┌──────────────────────┐
│ Local application  │ ──────────────────────► │ Client proxy         │
└────────────────────┘                         │ 127.0.0.1:1080       │
                                               └──────────┬───────────┘
                                                          │ TCP + TLS 1.3
                                                          ▼
                                               ┌──────────────────────┐
                                               │ Compatible server    │
                                               │ (not implemented)    │
                                               └──────────────────────┘
```

### Client Features

- **SOCKS5 Proxy** — Routes TCP `CONNECT` requests through the TLS tunnel.
- **TUN Interface** — A prototype source file exists but is not integrated; the client does not redirect device traffic.
- **Custom Certificates** — A PEM CA certificate bundle can be used to verify the server; providing it replaces the built-in Mozilla roots.
- **Loopback only** — The unauthenticated local proxy accepts loopback `--bind` addresses only; non-loopback addresses are rejected.

### Server Status

There is no server implementation or deployment configuration in this client project. A compatible server must implement the TLS and destination-request contract below before remote TCP connections can work.

## Project Structure

```
vpn-client/
├── Cargo.toml
├── README.md
└── src/
    ├── main.rs        CLI, TLS configuration, and client entry point
    ├── server.rs      TLS connection and destination negotiation
    ├── socks5.rs      Local SOCKS5 TCP proxy
    ├── types.rs       Destination request encoding
    ├── tun.rs         Unintegrated prototype; not part of the current executable
    └── util.rs        Unused helper; not part of the current executable
```

## Protocol Design

### Transport Layer: TLS 1.3 with Hybrid Key Exchange

The client uses TLS 1.3 and offers `X25519MLKEM768` first. The server must support that group for it to be negotiated; compiling the client alone does not guarantee post-quantum key exchange. No custom handshake protocol is used at the TLS transport layer.

**Connection flow**:
1. **TCP Connection** — Client connects to server on configured port (default 443)
2. **TLS 1.3 Handshake** — Offers X25519MLKEM768 first; the negotiated group depends on server support
3. **Certificate Verification** — Server certificate is verified against the built-in Mozilla roots, or exclusively against the CA certificates in a custom `--server-cert` PEM file
4. **Encrypted Channel** — The TLS 1.3 record layer provides authenticated encryption (AES-256-GCM or ChaCha20-Poly1305)

### Application Layer: TCP Destination Protocol

Over the encrypted TLS channel, the client sends one TCP destination request:

```text
"PQVPN" [version=1] [command=1/CONNECT] [ATYP] [destination] [port: 2 bytes, big-endian]
[server status: 1 SOCKS5 REP byte]
[bidirectional TCP application data]
```

`ATYP` follows SOCKS5 address types: `1` for IPv4, `3` for a domain (one-byte length), and `4` for IPv6. A zero status lets the client start relaying application bytes; a nonzero status is returned to the local SOCKS5 client. The TLS record layer provides integrity and encryption, so this control format does not add a separate MAC. **The server implementation must support this contract before the client can reach external destinations.**

## Client Modules

| Module | Purpose | Status |
|--------|---------|--------|
| `server.rs` | TLS connection and TCP destination negotiation with the VPN server | ✅ Client side implemented |
| `socks5.rs` | Local SOCKS5 TCP `CONNECT` proxy and TLS data relay | ✅ Implemented |
| `tun.rs` | TUN interface prototype; not integrated into the executable | ⚠️ Unintegrated |
| `types.rs` | Destination encoding for the client/server TCP tunnel contract | ✅ Implemented |
| `util.rs` | Version helper; not used by the current executable | ⚠️ Unused |

> **Note**: A separate `crypto.rs` module is **not needed** because post-quantum key exchange (X25519MLKEM768) is handled natively by the TLS 1.3 layer via rustls + aws-lc-rs.

## Dependencies

### Current Dependencies (`vpn-client/Cargo.toml`)

| Dependency | Version | Purpose |
|------------|---------|---------|
| `tokio` | 1 | Async runtime (net, io-util, macros, rt-multi-thread, time, sync) |
| `tokio-rustls` | 0.26 | Async TLS client integration |
| `rustls` | 0.23 | TLS 1.3 with native X25519MLKEM768 (default aws-lc-rs backend) |
| `webpki-roots` | 1.0 | Mozilla root CA trust anchors |
| `clap` | 4 | CLI argument parsing with derive macros |
| `anyhow` | 1 | Error handling with error chains |
| `tracing` | 0.1 | Structured logging |
| `tracing-subscriber` | 0.3 | Logging with ENV filter support |
| `rcgen` | 0.14 | Self-signed certificate generation (dev-dependency for tests) |

### Future Dependencies

| Dependency | Purpose |
|------------|---------|
| `tun` | TUN/TAP interface for full IP-layer tunneling |
| `postcard` + `bytes` | Binary serialization for application-layer protocol |

> **Important**: The `rustls` crate must use its **default backend** (`aws-lc-rs`). Do not enable the `ring` feature, as it does not support X25519MLKEM768.

## Building

### Prerequisites

- [Rust toolchain](https://rustup.rs/) (edition 2024)

A compatible server implementing the application protocol above is required to complete remote requests, but is not needed to compile the client.

### Compile the Client

```bash
cargo build --release
```

### Run the Client

```bash
# Start a local proxy on 127.0.0.1:1080
./target/release/vpn-client --server-domain vpn.example.com

# With custom server port
./target/release/vpn-client --port 1080 --server-domain vpn.example.com --server-port 8443

# With a custom CA certificate bundle (replaces the Mozilla roots)
./target/release/vpn-client --port 1080 --server-domain vpn.example.com --server-cert server-ca.pem
```

Configure applications to use a SOCKS5 proxy at `127.0.0.1:1080`. Only TCP `CONNECT` is supported; SOCKS5 `BIND`, `UDP ASSOCIATE`, and system-wide TUN routing are not implemented. Until a compatible server is available, the proxy will start locally but cannot complete remote requests.

The local proxy uses no SOCKS authentication and rejects non-loopback `--bind` addresses. It is therefore limited to local applications and cannot be exposed to other machines through this option.

### Run Tests

```bash
cargo test
```

The forwarding test uses a local TLS server simulator that implements the documented client contract. It checks the client's behavior, not interoperability with a real server; that requires testing against the future server implementation.

## Relevant Cryptographic Standards

The client uses ML-KEM-768 as part of its preferred hybrid TLS key exchange (FIPS 203). The other standards below are references for potential future work; ML-DSA and SLH-DSA are not implemented by this client.

| Standard | Algorithm | Purpose |
|----------|-----------|---------|
| [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) | ML-KEM (CRYSTALS-Kyber) | Post-quantum key exchange |
| [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) | ML-DSA (CRYSTALS-Dilithium) | Post-quantum digital signatures |
| [FIPS 205](https://csrc.nist.org/pubs/fips/205/final) | SLH-DSA (SPHINCS+) | Hash-based signatures |

## Network Compatibility

- SOCKS5 `CONNECT` accepts IPv4, IPv6, and domain destinations.
- TCP transport uses TLS; UDP and full-device traffic routing are not implemented.

## Development Status

This project is currently in **early development**.

### Completed

- ✅ `vpn-client/Cargo.toml` configured with rustls (aws-lc-rs backend) for native X25519MLKEM768
- ✅ `vpn-client/src/main.rs` with CLI argument parsing, TLS configuration, and certificate loading
- ✅ Local SOCKS5 TCP `CONNECT` proxy, bounded concurrent connections, and TLS forwarding client
- ✅ Client TCP destination protocol documented and tested against a local TLS server simulator (not a real server interoperability test)
- ✅ Unit test: `post_quantum_key_exchange_is_offered_first` — verifies X25519MLKEM768 is the first key exchange group
- ✅ Unit test: `server_cert_replaces_the_public_roots` — verifies custom certificate loading behavior
- ✅ `.gitignore` configured for build artifacts and sensitive files

### Planned

- ❌ Compatible VPN server implementation and end-to-end remote traffic routing
- ❌ TUN interface implementation (`tun.rs`)
- ❌ SOCKS5 `BIND` and `UDP ASSOCIATE`
- ❌ Authentication system (LDAP/OIDC)
- ❌ Docker/Proxmox deployment

### Next Steps

1. Implement the server side of the documented TCP destination protocol.
2. Verify end-to-end routing with that server.
3. Implement a TUN transport for system-wide IP routing.

## References

- **NIST Post-Quantum Cryptography**: https://csrc.nist.gov/projects/post-quantum-cryptography
- **NIST ML-KEM (FIPS 203)**: https://csrc.nist.gov/pubs/fips/203/final
- **NIST ML-DSA (FIPS 204)**: https://csrc.nist.gov/pubs/fips/204/final
- **NIST SLH-DSA (FIPS 205)**: https://csrc.nist.gov/pubs/fips/205/final
- **CRYSTALS-Kyber**: https://pq-crystals.org/kyber/
- **CRYSTALS-Dilithium**: https://pq-crystals.org/dilithium/
- **rustls**: https://github.com/rustls/rustls
- **aws-lc-rs**: https://github.com/aws/aws-lc-rs (cryptographic backend with X25519MLKEM768 support)
- **X25519MLKEM768**: Hybrid key exchange combining X25519 (classical) with ML-KEM-768 (post-quantum)

## License

This project is licensed under the **Business Source License 1.1 (BUSL 1.1)** by **MDQuantum**.

See the [LICENSE](LICENSE) file for details.

On the Change Date (2029-11-17), the license will automatically change to **Apache-2.0**.

## Contact

- **Website**: [mdquantum.xyz](https://mdquantum.xyz)
