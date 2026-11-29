//! The PROXY protocol (HAProxy's, v1 text and v2 binary) for Talaan behind a TCP load
//! balancer: the balancer writes the real client's address at the start of each connection,
//! before any LDAP or TLS bytes, and this crate reads it.
//!
//! Without it every client looks like the balancer, so Talaan's per-address lockout, rate
//! limit and connection cap would hit all clients at once.
//!
//! Only peers listed as trusted may state an address, and from them the header is required:
//! a trusted peer that sends none is refused, so a misconfigured balancer is noticed at once
//! instead of silently sharing one address. Anyone else is taken at their TCP address, and a
//! header they send is just garbage to the LDAP decoder. The header must arrive within a
//! timeout, so a stalled connection can't hold a slot.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};

/// An address range like `10.0.0.0/8` or `fd00::/8`; a bare address is a single host.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Cidr {
    net: IpAddr,
    bits: u8,
}

impl FromStr for Cidr {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        let bad = || format!("invalid address range {s:?}");
        let (ip, bits) = s.split_once('/').unwrap_or((s, ""));
        let net: IpAddr = ip.trim().parse().map_err(|_| bad())?;
        let max = if net.is_ipv4() { 32 } else { 128 };
        let bits = match bits.trim() {
            "" => max,
            b => b.parse().ok().filter(|b| *b <= max).ok_or_else(bad)?,
        };
        Ok(Cidr { net, bits })
    }
}

impl Cidr {
    pub fn contains(&self, ip: IpAddr) -> bool {
        let (a, b, width) = match (self.net, ip.to_canonical()) {
            (IpAddr::V4(n), IpAddr::V4(i)) => (u32::from(n) as u128, u32::from(i) as u128, 32),
            (IpAddr::V6(n), IpAddr::V6(i)) => (u128::from(n), u128::from(i), 128),
            _ => return false,
        };
        let shift = width - self.bits as u32;
        shift >= width || (a >> shift) == (b >> shift)
    }
}

/// Which peers are load balancers, and how long they get to send the header.
#[derive(Debug, Clone)]
pub struct Trust {
    pub proxies: Vec<Cidr>,
    pub timeout: Duration,
}

impl Default for Trust {
    fn default() -> Self {
        Self {
            proxies: vec![],
            timeout: Duration::from_secs(5),
        }
    }
}

impl Trust {
    pub fn trusts(&self, ip: IpAddr) -> bool {
        self.proxies.iter().any(|c| c.contains(ip))
    }
}

const V2_SIG: [u8; 12] = *b"\r\n\r\n\0\r\nQUIT\n";
const V1_MAX: usize = 107; // the spec's longest v1 line, CRLF included
const V2_MAX: usize = 4096; // addresses + TLVs; real balancers send far less

fn bad(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("PROXY header: {msg}"))
}

/// The client behind `peer`. From a trusted peer this reads the PROXY header, exactly its
/// bytes and no more, so the stream continues with the client's first LDAP or TLS byte.
/// A `LOCAL` header (the balancer's own health check) gives `peer` itself.
pub async fn client_addr<S: AsyncRead + Unpin>(
    stream: &mut S,
    peer: SocketAddr,
    trust: &Trust,
) -> io::Result<SocketAddr> {
    if !trust.trusts(peer.ip()) {
        return Ok(peer);
    }
    let got = tokio::time::timeout(trust.timeout, read_header(stream))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "PROXY header: timed out"))??;
    Ok(got.unwrap_or(peer))
}

/// `Some(client)`, or `None` for LOCAL / UNKNOWN (use the peer's address).
async fn read_header<S: AsyncRead + Unpin>(s: &mut S) -> io::Result<Option<SocketAddr>> {
    let mut head = [0u8; 5];
    s.read_exact(&mut head).await?;
    if &head == b"PROXY" {
        let mut line = head.to_vec();
        while !line.ends_with(b"\r\n") {
            if line.len() >= V1_MAX {
                return Err(bad("v1 line too long"));
            }
            line.push(s.read_u8().await?);
        }
        return parse_v1(&line);
    }
    if head != V2_SIG[..5] {
        return Err(bad("missing (the load balancer must send PROXY protocol)"));
    }
    let mut rest = [0u8; 11];
    s.read_exact(&mut rest).await?;
    if rest[..7] != V2_SIG[5..] {
        return Err(bad("bad v2 signature"));
    }
    let (ver_cmd, family) = (rest[7], rest[8]);
    let len = u16::from_be_bytes([rest[9], rest[10]]) as usize;
    if ver_cmd >> 4 != 2 {
        return Err(bad("unsupported version"));
    }
    if len > V2_MAX {
        return Err(bad("v2 header too long"));
    }
    let mut body = vec![0u8; len];
    s.read_exact(&mut body).await?;
    match ver_cmd & 0x0f {
        0 => return Ok(None), // LOCAL
        1 => {}
        _ => return Err(bad("unknown v2 command")),
    }
    parse_v2(family, &body)
}

fn parse_v1(line: &[u8]) -> io::Result<Option<SocketAddr>> {
    let text = std::str::from_utf8(line).map_err(|_| bad("v1 not text"))?;
    let parts: Vec<&str> = text.trim_end_matches("\r\n").split(' ').collect();
    match parts.as_slice() {
        ["PROXY", "UNKNOWN", ..] => Ok(None),
        ["PROXY", fam @ ("TCP4" | "TCP6"), src, _dst, sport, _dport] => {
            let ip: IpAddr = src.parse().map_err(|_| bad("v1 source address"))?;
            if (*fam == "TCP4") != ip.is_ipv4() {
                return Err(bad("v1 family and address disagree"));
            }
            let port: u16 = sport.parse().map_err(|_| bad("v1 source port"))?;
            Ok(Some(SocketAddr::new(ip, port)))
        }
        _ => Err(bad("v1 malformed")),
    }
}

fn parse_v2(family: u8, b: &[u8]) -> io::Result<Option<SocketAddr>> {
    match family >> 4 {
        // AF_INET: src(4) dst(4) sport(2) dport(2)
        1 if b.len() >= 12 => {
            let ip = Ipv4Addr::new(b[0], b[1], b[2], b[3]);
            Ok(Some(SocketAddr::new(
                ip.into(),
                u16::from_be_bytes([b[8], b[9]]),
            )))
        }
        // AF_INET6: src(16) dst(16) sport(2) dport(2)
        2 if b.len() >= 36 => {
            let mut a = [0u8; 16];
            a.copy_from_slice(&b[..16]);
            Ok(Some(SocketAddr::new(
                Ipv6Addr::from(a).into(),
                u16::from_be_bytes([b[32], b[33]]),
            )))
        }
        0 | 3 => Ok(None), // AF_UNSPEC / AF_UNIX: nothing usable, keep the peer
        1 | 2 => Err(bad("v2 address block too short")),
        _ => Err(bad("v2 unknown address family")),
    }
}

/// An axum listener for the HTTP port behind the same balancer. Headers are read on separate
/// tasks, so one slow connection never holds up the next accept.
///
/// `axum::serve(listener.tap_io(|_| {}), app.into_make_service_with_connect_info::<SocketAddr>())`
/// (`tap_io` from `axum::serve::ListenerExt` lets `ConnectInfo<SocketAddr>` carry the client).
#[cfg(feature = "axum")]
pub struct Listener {
    local: SocketAddr,
    rx: tokio::sync::mpsc::Receiver<(tokio::net::TcpStream, SocketAddr)>,
}

#[cfg(feature = "axum")]
impl Listener {
    pub fn new(tcp: tokio::net::TcpListener, trust: Trust) -> io::Result<Self> {
        let local = tcp.local_addr()?;
        let (tx, rx) = tokio::sync::mpsc::channel(64);
        let trust = std::sync::Arc::new(trust);
        tokio::spawn(async move {
            loop {
                let (mut sock, peer) = match tcp.accept().await {
                    Ok(c) => c,
                    Err(e) => {
                        tracing::warn!(error = %e, "accept failed");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let (tx, trust) = (tx.clone(), trust.clone());
                tokio::spawn(async move {
                    match client_addr(&mut sock, peer, &trust).await {
                        Ok(client) => {
                            let _ = tx.send((sock, client)).await;
                        }
                        Err(e) => tracing::debug!(%peer, error = %e, "connection refused"),
                    }
                });
            }
        });
        Ok(Self { local, rx })
    }
}

#[cfg(feature = "axum")]
impl axum::serve::Listener for Listener {
    type Io = tokio::net::TcpStream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.rx.recv().await {
            Some(c) => c,
            // The accept task only stops if the runtime does.
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        Ok(self.local)
    }
}

#[cfg(test)]
mod tests;
