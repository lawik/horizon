defmodule Horizon.Net.Udp do
  @moduledoc """
  One guest UDP endpoint (an address and port in the guest), relayed
  through a host UDP socket of its own.

  `Horizon.Net.Link` starts one for each guest endpoint that sends UDP it
  does not answer itself (DNS, DHCP, NTP), when the link was given a
  `:datagram` function. Every destination the endpoint sends to is
  decided once by that function, and decided again every
  #{div(30_000, 1000)} seconds so a change of policy reaches flows already
  open; what it allows is sent from the host socket.

  The mapping is endpoint-independent, as most NAT is: one host socket per
  guest endpoint, whoever it sends to, which is what lets WireGuard and
  tailscale keep a path open and STUN learn an address that holds. The
  filtering is not: a datagram that arrives at the host socket reaches the
  guest only from an address and port the guest sent to and was allowed
  to. Anything else is dropped, so nothing reaches a guest that it did
  not reach out to.

  The process stops after #{div(180_000, 1000)} seconds without a datagram either way,
  and a destination is forgotten after as long without one to or from it:
  an endpoint that stays up (tailscale's one socket) would otherwise fill
  its table of destinations for good, and reach no new one.
  """

  use GenServer, restart: :temporary

  alias Horizon.Net.Link
  alias Horizon.Net.Packet

  @idle_ms 180_000
  @tick_ms 30_000
  @active 100
  @max_peers 1024
  # How many ticks a destination is kept without a datagram to or from it.
  @idle_ticks div(@idle_ms, @tick_ms)

  @typedoc """
  What a `:datagram` function is given for a destination: a flow like a
  TCP connection's, of kind `:udp`. `quiet` is true when an answer already
  given is being checked again, which is not to be logged or recorded.
  What it answers for a destination: relay to
  `address`:`port` (normally the destination itself) or drop.
  """
  @type route :: {:relay, :inet.ip4_address(), :inet.port_number()} | :drop

  @spec start_link(keyword()) :: GenServer.on_start()
  def start_link(opts), do: GenServer.start_link(__MODULE__, opts)

  @doc "Relays one datagram the guest endpoint sent to `dst_ip`:`dst_port`."
  @spec datagram(pid(), Packet.ip(), :inet.port_number(), binary()) :: :ok
  def datagram(udp, dst_ip, dst_port, payload) do
    send(udp, {:datagram, dst_ip, dst_port, payload})
    :ok
  end

  @impl true
  def init(opts) do
    options = [:binary, active: @active, recbuf: 1_048_576, sndbuf: 1_048_576]

    case :gen_udp.open(0, options) do
      {:ok, socket} ->
        Process.send_after(self(), :tick, @tick_ms)

        {:ok,
         %{
           socket: socket,
           link: Keyword.fetch!(opts, :link),
           decide: Keyword.fetch!(opts, :decide),
           session: Keyword.get(opts, :session),
           guest_ip: Keyword.fetch!(opts, :guest_ip),
           guest_port: Keyword.fetch!(opts, :guest_port),
           # {dst_ip, dst_port} as the guest sees it => route
           routes: %{},
           # {address, port} relayed to => {dst_ip, dst_port}
           peers: %{},
           # {dst_ip, dst_port} => ticks since a datagram to or from it
           idle: %{},
           last: now()
         }}

      {:error, reason} ->
        {:stop, reason}
    end
  end

  @impl true
  def handle_info({:datagram, dst_ip, dst_port, payload}, state) do
    {route, state} = route(state, {dst_ip, dst_port})
    state = used(state, {dst_ip, dst_port})

    case route do
      {:relay, address, port} ->
        :gen_udp.send(state.socket, address, port, payload)
        {:noreply, %{state | last: now()}}

      :drop ->
        {:noreply, state}
    end
  end

  def handle_info({:udp, socket, address, port, data}, %{socket: socket} = state) do
    case state.peers do
      %{{^address, ^port} => {dst_ip, dst_port}} ->
        %{link: link} = state

        for frame <-
              Packet.udp_frames(
                link.gateway_mac,
                link.guest_mac,
                dst_ip,
                state.guest_ip,
                dst_port,
                state.guest_port,
                data,
                link.mtu
              ),
            do: Link.transmit(link, frame)

        {:noreply, used(%{state | last: now()}, {dst_ip, dst_port})}

      _unasked ->
        {:noreply, state}
    end
  end

  def handle_info({:udp_passive, socket}, %{socket: socket} = state) do
    :inet.setopts(socket, active: @active)
    {:noreply, state}
  end

  def handle_info(:tick, state) do
    if now() - state.last >= @idle_ms do
      {:stop, :normal, state}
    else
      Process.send_after(self(), :tick, @tick_ms)
      {:noreply, state |> recheck() |> age()}
    end
  end

  def handle_info(_other, state), do: {:noreply, state}

  @impl true
  def terminate(_reason, state) do
    :gen_udp.close(state.socket)
    :ok
  end

  defp route(state, destination) do
    case state.routes do
      %{^destination => route} ->
        {route, state}

      routes when map_size(routes) >= @max_peers ->
        {:drop, state}

      _new ->
        route = decide(state, destination)
        {route, remember(state, destination, route)}
    end
  end

  defp decide(state, {dst_ip, dst_port}, quiet? \\ false) do
    state.decide.(%{
      quiet: quiet?,
      session: state.session,
      kind: :udp,
      host: nil,
      dst_ip: dst_ip,
      dst_port: dst_port,
      guest_ip: state.guest_ip,
      guest_port: state.guest_port,
      origin: Horizon.origin(state.session, List.to_tuple(:binary.bin_to_list(state.guest_ip)))
    })
  end

  defp remember(state, destination, {:relay, address, port} = route),
    do: %{
      state
      | routes: Map.put(state.routes, destination, route),
        peers: Map.put(state.peers, {address, port}, destination)
    }

  defp remember(state, destination, :drop), do: %{state | routes: Map.put(state.routes, destination, :drop)}

  # A destination whose answer changed is forgotten, and decided (and
  # recorded) afresh by its next datagram.
  defp recheck(state) do
    Enum.reduce(state.routes, state, fn {destination, route}, state ->
      if decide(state, destination, true) == route, do: state, else: forget(state, destination, route)
    end)
  end

  defp forget(state, destination, {:relay, address, port}),
    do: %{
      state
      | routes: Map.delete(state.routes, destination),
        peers: Map.delete(state.peers, {address, port}),
        idle: Map.delete(state.idle, destination)
    }

  defp forget(state, destination, :drop),
    do: %{state | routes: Map.delete(state.routes, destination), idle: Map.delete(state.idle, destination)}

  # Only a destination with an answer is kept count of: one over the limit
  # has none to forget.
  defp used(state, destination) when is_map_key(state.routes, destination),
    do: %{state | idle: Map.put(state.idle, destination, 0)}

  defp used(state, _destination), do: state

  defp age(state) do
    Enum.reduce(state.routes, state, fn {destination, route}, state ->
      case Map.get(state.idle, destination, 0) + 1 do
        ticks when ticks >= @idle_ticks -> forget(state, destination, route)
        ticks -> %{state | idle: Map.put(state.idle, destination, ticks)}
      end
    end)
  end

  defp now(), do: System.monotonic_time(:millisecond)
end
