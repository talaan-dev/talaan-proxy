use super::*;
use tokio::io::AsyncWriteExt;

fn trust(list: &[&str]) -> Trust {
    Trust {
        proxies: list.iter().map(|s| s.parse().unwrap()).collect(),
        timeout: Duration::from_millis(200),
    }
}

const LB: &str = "10.0.0.5:40000";

/// Send `bytes` from `peer`; return what the server concluded and what it reads next.
async fn run(peer: &str, t: &Trust, bytes: &[u8]) -> (io::Result<SocketAddr>, Vec<u8>) {
    let (mut client, mut server) = tokio::io::duplex(8192);
    client.write_all(bytes).await.unwrap();
    drop(client);
    let r = client_addr(&mut server, peer.parse().unwrap(), t).await;
    let mut rest = Vec::new();
    let _ = server.read_to_end(&mut rest).await;
    (r, rest)
}

fn v2(cmd: u8, fam: u8, addr: &[u8]) -> Vec<u8> {
    let mut b = V2_SIG.to_vec();
    b.push(0x20 | cmd);
    b.push(fam);
    b.extend_from_slice(&(addr.len() as u16).to_be_bytes());
    b.extend_from_slice(addr);
    b
}

#[tokio::test]
async fn v1_v2_and_the_stream_after() {
    let t = trust(&["10.0.0.0/8"]);
    let ldap = b"\x30\x0c\x02\x01\x01"; // the start of an LDAP message

    let mut b = b"PROXY TCP4 203.0.113.7 10.0.0.9 51000 389\r\n".to_vec();
    b.extend_from_slice(ldap);
    let (r, rest) = run(LB, &t, &b).await;
    assert_eq!(r.unwrap(), "203.0.113.7:51000".parse().unwrap());
    assert_eq!(rest, ldap, "exactly the header was consumed");

    let (r, _) = run(LB, &t, b"PROXY TCP6 2001:db8::7 2001:db8::1 51000 636\r\n").await;
    assert_eq!(r.unwrap(), "[2001:db8::7]:51000".parse().unwrap());
    let (r, rest) = run(LB, &t, b"PROXY UNKNOWN\r\nX").await;
    assert_eq!((r.unwrap(), rest), (LB.parse().unwrap(), b"X".to_vec()));

    let mut a4 = vec![198, 51, 100, 9, 10, 0, 0, 9];
    a4.extend_from_slice(&52000u16.to_be_bytes());
    a4.extend_from_slice(&389u16.to_be_bytes());
    a4.extend_from_slice(&[0x01, 0x00, 0x02, 0xAB, 0xCD]); // a TLV, skipped
    let mut b = v2(1, 0x11, &a4);
    b.extend_from_slice(ldap);
    let (r, rest) = run(LB, &t, &b).await;
    assert_eq!(r.unwrap(), "198.51.100.9:52000".parse().unwrap());
    assert_eq!(rest, ldap);

    let mut a6 = vec![0u8; 36];
    a6[..16].copy_from_slice(&"2001:db8::42".parse::<Ipv6Addr>().unwrap().octets());
    a6[32..34].copy_from_slice(&53000u16.to_be_bytes());
    let (r, _) = run(LB, &t, &v2(1, 0x21, &a6)).await;
    assert_eq!(r.unwrap(), "[2001:db8::42]:53000".parse().unwrap());

    // The balancer's health check (LOCAL) keeps its own address.
    let (r, _) = run(LB, &t, &v2(0, 0x00, &[])).await;
    assert_eq!(r.unwrap(), LB.parse().unwrap());
}

#[tokio::test]
async fn trust_rules_and_bad_input() {
    let t = trust(&["10.0.0.0/8"]);
    // An untrusted peer can't claim an address; its bytes stay for LDAP to reject.
    let spoof = b"PROXY TCP4 1.2.3.4 10.0.0.9 1 389\r\n";
    let (r, rest) = run("198.51.100.1:1234", &t, spoof).await;
    assert_eq!(r.unwrap(), "198.51.100.1:1234".parse().unwrap());
    assert_eq!(rest, spoof.to_vec(), "nothing consumed");

    // A trusted peer must send the header.
    let (r, _) = run(LB, &t, b"\x30\x0c\x02\x01\x01").await;
    assert!(r.is_err());
    for junk in [
        &b"PROXY TCP4 1.2.3.4 5.6.7.8 nope 389\r\n"[..],
        b"PROXY TCP4 2001:db8::1 5.6.7.8 1 389\r\n",
        b"PROXY TCP9 1.2.3.4\r\n",
        &[b'P'; 200][..],
    ] {
        assert!(
            run(LB, &t, junk).await.0.is_err(),
            "{:?}",
            String::from_utf8_lossy(junk)
        );
    }
    let mut long = b"PROXY ".to_vec();
    long.extend(std::iter::repeat_n(b'1', 150));
    assert!(
        run(LB, &t, &long).await.0.is_err(),
        "v1 longer than the spec allows"
    );
    assert!(
        run(LB, &t, &v2(1, 0x11, &[1, 2, 3])).await.0.is_err(),
        "short v2 address"
    );

    // A trusted peer that sends nothing is cut off after the timeout.
    let (_client, mut server) = tokio::io::duplex(64);
    let r = client_addr(&mut server, LB.parse().unwrap(), &t).await;
    assert_eq!(r.unwrap_err().kind(), io::ErrorKind::TimedOut);
}

#[test]
fn cidr() {
    let lan: Cidr = "10.0.0.0/8".parse().unwrap();
    assert!(lan.contains("10.1.2.3".parse().unwrap()));
    assert!(!lan.contains("11.0.0.1".parse().unwrap()));
    assert!(lan.contains("::ffff:10.0.0.1".parse().unwrap()));
    assert!(
        "::/0"
            .parse::<Cidr>()
            .unwrap()
            .contains("2001:db8::1".parse().unwrap())
    );
    assert!("10.0.0.0/33".parse::<Cidr>().is_err());
}

#[cfg(feature = "axum")]
#[tokio::test]
async fn axum_listener_hands_on_the_client() {
    use axum::serve::Listener as _;
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap();
    let mut l = Listener::new(tcp, trust(&["127.0.0.1"])).unwrap();
    // One stalled connection must not block the next one.
    let _stalled = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
    c.write_all(b"PROXY TCP4 192.0.2.10 127.0.0.1 40404 8080\r\nGET")
        .await
        .unwrap();
    let (mut io, client) = tokio::time::timeout(Duration::from_secs(2), l.accept())
        .await
        .unwrap();
    assert_eq!(client, "192.0.2.10:40404".parse().unwrap());
    let mut first = [0u8; 3];
    io.read_exact(&mut first).await.unwrap();
    assert_eq!(&first, b"GET");
}
