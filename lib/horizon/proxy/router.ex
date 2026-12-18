defmodule Horizon.Proxy.Router do
  @moduledoc """
  Decides where a guest's connection really goes.

  This is the point where policy from the control plane meets traffic:
  `Horizon.Net.Conn` calls `route/1` once per connection, after it
  has seen enough of the first bytes to classify it, and connects to
  whatever comes back.

    * `:mitm` sends TLS and HTTP to the intercepting listeners, where
      requests can be read and changed (`Horizon.Proxy.Http`).
    * `:passthrough` connects straight to the address the guest dialled.
      The connection is attributed and logged but not opened.
    * `:deny` resets it.
    * `:git` sends an SSH connection to the git door (`Horizon.Git.Ssh`).

  `route_datagram/1` decides guest UDP, per destination (`Horizon.Net.Udp`).

  `preroute/1` is the same decision taken earlier, on the guest's SYN,
  from the name the guest resolved the address as: when the policy's
  answer does not depend on what the connection turns out to carry, it is
  acted on before the handshake.
  """

  alias Horizon.Activity
  alias Horizon.Git.Ssh, as: GitDoor
  alias Horizon.Net
  alias Horizon.Net.Dns
  alias Horizon.Net.Packet
  alias Horizon.Proxy
  alias Horizon.Proxy.Flows

  require Logger

  @spec route(map()) :: Horizon.Net.Conn.route()
  def route(flow) do
    flow = %{flow | host: flow.host || Dns.name_for(flow.session, flow.dst_ip)}
    action = decide(flow)
    record(flow, action)

    case {action, flow.kind} do
      {:deny, _kind} -> :reject
      {:mitm, :tls} -> {:connect, {127, 0, 0, 1}, Proxy.port(:tls), &Flows.register(&1, flow)}
      {:mitm, :http} -> {:connect, {127, 0, 0, 1}, Proxy.port(:http), &Flows.register(&1, flow)}
      {:git, :ssh} -> {:connect, {127, 0, 0, 1}, GitDoor.port(), &Flows.register(&1, flow)}
      {_passthrough, _kind} -> {:connect, List.to_tuple(:binary.bin_to_list(flow.dst_ip)), flow.dst_port, nil}
    end
  end

  @doc """
  Decides a connection on the guest's SYN, before anything has been said
  on it, when that can be done: when every kind of connection to the
  name the guest resolved the address as (or to the bare address) gets
  the same action.

    * All passed through: connect upstream first, then let the guest in.
      The guest sees the server's real latency (tailscale picks its relay
      by it) and a real refusal. The first bytes are classified anyway,
      to record the connection by its TLS name or `Host`, and to refuse it
      after all if the policy denies that name.
    * All denied: reset the SYN.
    * Anything else, such as interception for TLS: `:sniff`, and
      `route/1` decides once the first bytes are in.
  """
  @spec preroute(map()) :: Horizon.Net.Conn.preroute()
  def preroute(flow) do
    # Every name the address may be serving, not just the last resolved:
    # connecting first is only safe if none of them would be treated
    # differently from a plain passthrough.
    names =
      case Dns.names_for(flow.session, flow.dst_ip) do
        [] -> [nil]
        names -> names
      end

    flow = %{flow | host: hd(names)}

    actions =
      for host <- names, kind <- [:tls, :http, :ssh, :unknown], uniq: true do
        decide(%{flow | host: host, kind: kind})
      end

    case actions do
      [:passthrough] ->
        {:connect, List.to_tuple(:binary.bin_to_list(flow.dst_ip)), flow.dst_port, &observe(&1, flow.host)}

      [:deny] ->
        record(flow, :deny)
        :reject

      _depends_on_kind ->
        :sniff
    end
  end

  @doc """
  Decides where a guest's UDP to a destination goes: relayed to it as it
  is, or dropped. UDP cannot be intercepted, so only a destination the
  policy passes through for `:udp` is relayed, and only when every name
  the guest resolved its address as is passed through for `:tls` too:
  otherwise QUIC would be a way around interception and refusals. The
  gateway, the control plane, private addresses (unless allowed) and
  multicast and broadcast addresses are never relayed to.

  Logged and recorded like a connection, unless `flow.quiet`: an answer
  already given being checked again.
  """
  @spec route_datagram(map()) :: Horizon.Net.Udp.route()
  def route_datagram(flow) do
    names =
      case Dns.names_for(flow.session, flow.dst_ip) do
        [] -> [nil]
        names -> names
      end

    flow = %{flow | host: hd(names)}
    actions = for host <- names, uniq: true, do: decide_datagram(%{flow | host: host})
    action = if actions == [:passthrough], do: :passthrough, else: :deny

    unless Map.get(flow, :quiet, false), do: record(flow, action)

    if action == :passthrough,
      do: {:relay, List.to_tuple(:binary.bin_to_list(flow.dst_ip)), flow.dst_port},
      else: :drop
  end

  defp decide_datagram(flow) do
    hooks = Horizon.hooks()
    udp = hooks.decide(flow.session, :udp, flow.host, flow.dst_port)
    tls = if flow.host, do: hooks.decide(flow.session, :tls, flow.host, flow.dst_port), else: :passthrough

    cond do
      udp != :passthrough -> :deny
      tls != :passthrough -> :deny
      flow.dst_ip == Net.gateway_ip() -> :deny
      multicast_or_broadcast?(flow.dst_ip) -> :deny
      Net.control_plane?(flow.dst_ip, flow.dst_port) -> :deny
      private_refused?(flow.dst_ip) -> :deny
      true -> :passthrough
    end
  end

  defp multicast_or_broadcast?(<<first, _::24>>), do: first >= 224

  # The name the connection gave for itself wins over the DNS one. A
  # connection already passed through that turns out to be for a name the
  # policy denies, or wants intercepted or sent to the git door, is ended:
  # it must never get through unexamined. Its client's retry is decided
  # on its first bytes, now that the name is known to resolve here.
  defp observe(flow, resolved) do
    flow = %{flow | host: flow.host || resolved}

    action =
      case decide(flow) do
        :passthrough -> :passthrough
        _other -> :deny
      end

    # Its name is now known to resolve here even if the guest's lookup was
    # answered before this process knew of it (a cached answer across a
    # restart): without it, every retry would be connected first again,
    # and ended again, for good.
    if action == :deny and is_binary(flow.host), do: Dns.remember_name(flow.session, flow.host, flow.dst_ip)

    record(flow, action)
    if action == :deny, do: :reject, else: :ok
  end

  defp record(flow, action) do
    summary = "#{flow.kind} #{flow.host || "?"} (#{Packet.format_ip(flow.dst_ip)}:#{flow.dst_port})"
    Logger.info("#{Horizon.who(flow)}: #{summary} -> #{action}")

    details = %{kind: flow.kind, host: flow.host, ip: Packet.format_ip(flow.dst_ip), port: flow.dst_port}
    Activity.record(flow.session, :connection, action, summary, Horizon.tag(details, flow))
  end

  defp decide(flow) do
    action = effective(Horizon.hooks().decide(flow.session, flow.kind, flow.host, flow.dst_port), flow.kind)

    cond do
      flow.dst_ip == Net.gateway_ip() -> :deny
      Net.control_plane?(flow.dst_ip, flow.dst_port) -> :deny
      action == :passthrough and private_refused?(flow.dst_ip) -> :deny
      true -> action
    end
  end

  # What an action means for a kind of connection: only TLS and HTTP can
  # be intercepted, and only SSH goes to the git door; anything else is
  # connected as it is. Settled before the checks below, so a connection
  # that ends up passed through is checked like one the policy passed.
  defp effective(:mitm, kind) when kind in [:unknown, :ssh], do: :passthrough
  defp effective(:git, kind) when kind != :ssh, do: :passthrough
  # `:allow` is the policy's word for a name that may resolve; for a
  # connection it can only mean this.
  defp effective(:allow, _kind), do: :passthrough
  defp effective(action, _kind), do: action

  # Passed through, a guest could otherwise talk to the host's loopback
  # services and to everything on its local network.
  defp private_refused?(ip), do: Net.private?(ip) and not Horizon.hooks().setting(:allow_private_networks)
end
