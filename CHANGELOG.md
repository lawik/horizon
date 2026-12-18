# Changelog

## Unreleased

- UDP beyond DNS, DHCP and NTP, for a link given a `:datagram` function
  (`Horizon.Proxy.Router.route_datagram/1`): each guest UDP endpoint gets
  a `Horizon.Net.Udp`, one host socket relaying to the destinations the
  policy passes through for the new `:udp` kind. Replies reach the guest
  only from where it sent, larger ones as IPv4 fragments
  (`Horizon.Net.Packet.udp_frames/8`). Never to the gateway, the control
  plane, private addresses unless allowed, multicast or broadcast, or a
  name whose TLS is not passed through (QUIC around interception).
  Without the option, such UDP is dropped as before.
- `answer_request/4`, optional: the policy may answer a request from its
  body instead of relaying it, such as a token endpoint answering a
  refresh with the placeholder that names the same login. Asked after
  `check_request`, which answers without reading the body.
- `apply_headers/4` and `check_request/5`, optional: the same hooks given
  the request's origin (what in the guest sent it, from `origin/2`), so a
  policy can add a credential, or allow a request, for one agent or
  service rather than for the whole guest. Called instead of the shorter
  ones when exported.
- `rewrite_body/4`, an optional hook: the policy may change an allowed
  request's body before it is relayed, given the method, host and path.
  Such a body is read whole and sent with a `content-length` to fit;
  every other body still streams through, and one with a
  `content-encoding` is never offered.
- A guest may send from any address in its subnet, not only its own:
  connections are told apart by source address, and answered there. The
  optional `origin/2` hook names what sent from an address (an agent
  given an address of its own), and that name is in every flow
  (`:origin`, with `:guest_ip`), log line (`vm/agent`) and activity
  entry (`details.origin`).
- `resolve/2`, an optional hook: the data plane's resolver answers a name
  itself with the address the embedding application gives, for names the
  guest is to reach through the data plane that the world does not
  resolve (a forge on a private network the host reaches).
- Fix: deciding on the SYN went by the last name the guest resolved to
  an address, so when several names share one (a CDN, a provider's
  services) a connection to an intercepted name could be passed through
  unexamined, its policy (header injection, path rules, refusals) never
  applied. The resolver now remembers every name recently resolved to an
  address, a connection is only connected first when none of them would
  be treated otherwise, and one passed through that turns out to name a
  host the policy would intercept is ended rather than let through.
- Pings are answered for the gateway only. The link answered every ping
  itself, for any address, in a millisecond; tailscale in a guest, with
  UDP blocked, measured its relays by ping and picked one at random.
  ICMP is not relayed, so pings to other addresses now go unanswered.
- `sign_request/4`, an optional hook with the last say over an allowed
  request's headers and its whole URL, for credentials that sign requests
  (AWS Signature Version 4) instead of travelling in a header.
- `check_request/4`, an optional hook: the policy sees each intercepted
  request before it is relayed and may answer it itself, so nothing goes
  upstream (refusing git over HTTPS, say).
- The git door (`Horizon.Git.Ssh`): SSH connections the policy gives the
  new `:git` action are served by an SSH server in the data plane instead
  of reaching the forge. Each `git-upload-pack` / `git-receive-pack` is
  put to the new optional `git_authorize/4` hook, with the guest known by
  its link, not its key; allowed, it is relayed to the real forge logged
  in with a key the embedding application holds, the forge's host key
  checked against pinned fingerprints. The guest never holds the forge
  key. Its host key is in `<ca_dir>/ssh`.
- SSH is recognised by its client banner: a new connection kind, `:ssh`,
  which `decide/4` is asked about. Implementations must answer for it.
- Fix: a `:mitm` decision for a connection that cannot be intercepted
  (neither TLS nor HTTP) became a passthrough without the private-network
  check, so it could reach the host's local network.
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
