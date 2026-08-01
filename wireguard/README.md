# WireGuard transport

`docker compose --profile vpn up -d` generates peer configs into
`wireguard/config/` (gitignored — they contain private keys).

Import `wireguard/config/peer1/peer1.conf` into the WireGuard client, connect,
and the peer receives an address in `10.13.13.0/24` — the `corporate-vpn` zone
in `proxy/policies/networks.yaml`.

That zone is flagged `require_tunnel: true`, so the address alone is not enough:
the terminator must also attach an attestation header. Without it the request is
treated as a spoofed claim and denied. See
[../docs/architecture.md](../docs/architecture.md).

**Trusted transport is not access.** A connected peer that has not
authenticated reaches nothing; the proxy's default deny still applies. The VPN
provides confidentiality and one risk signal, nothing more.

## Source-IP preservation

The image masquerades outbound traffic by default, which would hide the peer's
real address from the proxy and make `ip_in_vpn()` meaningless. Add this to
`wireguard/config/wg0.conf` after first start, then restart the container:

```
PostUp = iptables -t nat -I POSTROUTING 1 -s 10.13.13.0/24 -d 172.28.0.0/16 -j RETURN
```

`172.28.0.0/16` is the `edge` network's fixed IPAM block from
`docker-compose.yml`. See [../docs/architecture.md](../docs/architecture.md)
for the reasoning and the alternative.

This has not been exercised against a real peer yet.
