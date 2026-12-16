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
  """

  alias Horizon.Activity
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

    summary = "#{flow.kind} #{flow.host || "?"} (#{Packet.format_ip(flow.dst_ip)}:#{flow.dst_port})"
    Logger.info("#{flow.session}: #{summary} -> #{action}")
    Activity.record(flow.session, :connection, action, summary)

    case {action, flow.kind} do
      {:deny, _kind} -> :reject
      {:mitm, :tls} -> {:connect, {127, 0, 0, 1}, Proxy.port(:tls), &Flows.register(&1, flow)}
      {:mitm, :http} -> {:connect, {127, 0, 0, 1}, Proxy.port(:http), &Flows.register(&1, flow)}
      {_passthrough, _kind} -> {:connect, List.to_tuple(:binary.bin_to_list(flow.dst_ip)), flow.dst_port, nil}
    end
  end

  defp decide(flow) do
    action = Horizon.hooks().decide(flow.session, flow.kind, flow.host, flow.dst_port)

    cond do
      flow.dst_ip == Net.gateway_ip() ->
        :deny

      Net.control_plane?(flow.dst_ip, flow.dst_port) ->
        :deny

      # Passed through, a guest could otherwise talk to the host's
      # loopback services and to everything on its local network.
      action == :passthrough and Net.private?(flow.dst_ip) and not Horizon.hooks().setting(:allow_private_networks) ->
        :deny

      action == :mitm and flow.kind == :unknown ->
        :passthrough

      true ->
        action
    end
  end
end
