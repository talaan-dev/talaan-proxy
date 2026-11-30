# talaan-proxy

PROXY protocol (HAProxy's v1 text and v2 binary) for Talaan behind a TCP load balancer.

**Docs:** [Behind a TCP load balancer](https://talaan-dev.github.io/docs/guides/security.html#behind-a-tcp-load-balancer-proxy-protocol). Built into the `talaan` server since 0.4.0 (inert
until `[proxy] trusted` is set); on Kubernetes with MetalLB, the chart's `lanService` with
`externalTrafficPolicy: Local` keeps client addresses without it.

Part of [Talaan](https://github.com/talaan-dev/talaan), a lightweight LDAPv3 + SCIM directory server with a full
change history. A TCP load balancer (HAProxy, nginx `stream`, Traefik TCP, AWS NLB, ...) hides the client: every
connection seems to come from the balancer, so Talaan's per-address lockout, rate limit and connection cap would hit
every client at once. With the PROXY protocol the balancer writes the real client address at the start of each
connection, and Talaan reads it.

- **Only trusted peers** (`[proxy] trusted = ["10.0.0.0/8"]`) may state an address. Everyone else is taken at their
  TCP address, and a header they send is not believed.
- **Required from trusted peers:** a balancer that forgets to send the header is refused, so the mistake shows at
  once instead of every client quietly sharing one address. A `LOCAL` header (the balancer's health check) is
  accepted as the balancer itself.
- **Exactly the header is read**, before TLS (LDAPS, StartTLS) or LDAP, within a timeout (default 5 s), so a stalled
  connection can't hold a slot. Lengths are capped.
- **HTTP too:** with the `axum` feature, `talaan_proxy::Listener` does the same for the HTTP port, reading headers on
  separate tasks so one slow connection never delays the next.

HAProxy example (`send-proxy-v2` on each server line):

```haproxy
frontend ldap
    mode tcp
    bind :389
    default_backend talaan
backend talaan
    mode tcp
    server t1 talaan-0.talaan:389 send-proxy-v2 check
```

```toml
[dependencies]
talaan-proxy = "0.4.0"
```

License: Apache-2.0
