# Changelog

## Unreleased

- Connections can be decided on the guest's SYN (`Horizon.Proxy.Router.preroute/1`,
  given to a link as `:preroute`). When the policy passes every kind of
  connection to a name through, the upstream is connected before the
  guest's handshake is answered, so the guest sees the server's real
  latency and a real refusal; tailscale in a guest, which picks its relay
  by the latency of its HTTPS probes, picked an arbitrary one before. The
  first bytes are still classified for the record, and a denied TLS name
  still ends the connection. Denied on every kind, the SYN is reset.
- Activity entries carry `:details`, what their summary says in parts
  (kind, host, address and port of a connection; method and URL of a
  request), for aggregating by host.

## v0.1.0

- The userspace network stack and intercepting proxy from groundfall,
  with DHCP and SNTP for the guest, behind `Horizon.Hooks`.
