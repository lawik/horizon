defmodule Horizon.Net.Link do
  @moduledoc """
  The host end of one guest's network cable.

  The VMM connects the guest's virtio-net device to a unix socket this
  process listens on (QEMU's `-netdev stream`), and every Ethernet frame
  the guest sends arrives here, prefixed with its length. There is no
  tap device, bridge or route on the host: the guest's whole network is
  this process, so nothing leaves the VM without passing through code in
  this application.

  The link answers ARP for every address, so the guest sends everything
  to us whatever it thinks it is talking to. TCP connections each get a
  `Horizon.Net.Conn`, DNS queries go to `Horizon.Net.Dns`, DHCP to
  `Horizon.Net.Dhcp`, NTP to `Horizon.Net.Sntp`, pings to the gateway are
  answered (ICMP is not relayed, so pings to anything else go unanswered),
  and anything else is dropped. Other UDP is dropped too unless the link
  is given a `:datagram` function: then each guest UDP endpoint gets a
  `Horizon.Net.Udp`, which relays what that function allows.

  ## Options

    * `:socket_path` (required): where to listen for the VMM
    * `:guest_mac` (required): the guest NIC's MAC address, 6 bytes
    * `:router` (required): called once per guest TCP connection with
      its flow, see `Horizon.Proxy.Router.route/1`
    * `:preroute`: called on each guest SYN, to decide a connection
      before the handshake where that is possible, see
      `Horizon.Proxy.Router.preroute/1`. Without it every connection is
      accepted first and routed on its first bytes.
    * `:datagram`: called for each new destination of guest UDP other
      than DNS, DHCP and NTP, see `Horizon.Proxy.Router.route_datagram/1`
      and `Horizon.Net.Udp`. Without it, such UDP is dropped.
    * `:session`: what the guest is called in policy, activity and
      capture
    * `:guest_ip`, `:gateway_ip`, `:netmask`, `:mtu`: the addressing,
      `Horizon.Net`'s by default
    * `:lease_seconds`: the DHCP lease, a day by default
    * `:pcap`: a path to write every frame in either direction to, for
      reading with tcpdump or Wireshark
    * `:name`: to register the process under
  """

  use GenServer

  alias Horizon.Net.Conn
  alias Horizon.Net.Dhcp
  alias Horizon.Net.Dns
  alias Horizon.Net.Packet
  alias Horizon.Net.Sntp
  alias Horizon.Net.Udp

  @gateway_mac <<0x52, 0x54, 0x00, 0x67, 0x6E, 0x64>>
  @frames_per_wakeup 200
  @first_local_port 49_152
  @max_udp_endpoints 256

  @type option ::
          {:socket_path, Path.t()}
          | {:session, String.t()}
          | {:guest_ip, Packet.ip()}
          | {:gateway_ip, Packet.ip()}
          | {:guest_mac, Packet.mac()}
          | {:router, (map() -> Conn.route())}
          | {:preroute, (map() -> Conn.preroute()) | nil}
          | {:datagram, (map() -> Udp.route()) | nil}
          | {:netmask, Packet.ip()}
          | {:mtu, pos_integer()}
          | {:lease_seconds, pos_integer()}
          | {:pcap, Path.t() | nil}
          | {:name, GenServer.name()}

  @doc "Sends a frame to the guest over `link`, the map connections are given."
  @spec transmit(Conn.link(), iodata()) :: :ok | {:error, term()}
  def transmit(%{pcap: nil, socket: socket}, frame), do: :gen_tcp.send(socket, frame)

  def transmit(%{pcap: pcap, socket: socket}, frame) do
    capture(pcap, frame)
    :gen_tcp.send(socket, frame)
  end

  defp capture(pcap, frame) do
    size = IO.iodata_length(frame)
    now = System.os_time(:microsecond)

    IO.binwrite(pcap, [
      <<div(now, 1_000_000)::little-32, rem(now, 1_000_000)::little-32, size::little-32, size::little-32>>,
      frame
    ])
  end

  defp open_capture(nil), do: nil

  defp open_capture(path) do
    pcap = File.open!(path, [:write, :binary])

    IO.binwrite(
      pcap,
      <<0xA1B2C3D4::little-32, 2::little-16, 4::little-16, 0::32, 0::32, 65_535::little-32, 1::little-32>>
    )

    pcap
  end

  @spec start_link([option()]) :: GenServer.on_start()
  def start_link(opts), do: GenServer.start_link(__MODULE__, opts, Keyword.take(opts, [:name]))

  @doc """
  Opens a TCP connection from the host to `port` on the guest and
  bridges it to `socket`, an accepted host socket the caller owns.
  """
  @spec open(GenServer.server(), :inet.port_number(), port()) :: :ok | {:error, term()}
  def open(link, port, socket) do
    with {:ok, conn} <- GenServer.call(link, {:open, port}) do
      case :gen_tcp.controlling_process(socket, conn) do
        :ok ->
          send(conn, {:host_socket, socket})
          :ok

        # Without its socket the connection would wait for it for good.
        {:error, reason} ->
          Process.exit(conn, :shutdown)
          {:error, reason}
      end
    end
  end

  @doc "Whether the VMM is currently connected."
  @spec up?(GenServer.server()) :: boolean()
  def up?(link), do: GenServer.call(link, :up?)

  @impl true
  def init(opts) do
    Process.flag(:trap_exit, true)
    path = Keyword.fetch!(opts, :socket_path)
    File.rm(path)

    {:ok, listener} =
      :gen_tcp.listen(0, [:binary, packet: 4, active: false, ifaddr: {:local, path}, backlog: 4])

    File.chmod(path, 0o600)
    link = self()
    spawn_link(fn -> accept_loop(listener, link) end)

    {:ok,
     %{
       listener: listener,
       path: path,
       pcap: open_capture(Keyword.get(opts, :pcap)),
       socket: nil,
       session: Keyword.get(opts, :session),
       guest_ip: Keyword.get(opts, :guest_ip, Horizon.Net.guest_ip()),
       gateway_ip: Keyword.get(opts, :gateway_ip, Horizon.Net.gateway_ip()),
       netmask: Keyword.get(opts, :netmask, Horizon.Net.netmask()),
       guest_mac: Keyword.fetch!(opts, :guest_mac),
       router: Keyword.fetch!(opts, :router),
       preroute: Keyword.get(opts, :preroute),
       datagram: Keyword.get(opts, :datagram),
       udp_endpoints: 0,
       mtu: Keyword.get(opts, :mtu, Horizon.Net.mtu()),
       lease_seconds: Keyword.get(opts, :lease_seconds, 86_400),
       conns: %{},
       keys: %{},
       next_port: @first_local_port
     }}
  end

  defp accept_loop(listener, link) do
    case :gen_tcp.accept(listener) do
      {:ok, socket} ->
        :ok = :gen_tcp.controlling_process(socket, link)
        send(link, {:link_up, socket})
        accept_loop(listener, link)

      {:error, _closed} ->
        :ok
    end
  end

  @impl true
  def handle_call({:open, _port}, _from, %{socket: nil} = state), do: {:reply, {:error, :link_down}, state}

  def handle_call({:open, port}, _from, state) do
    local = state.next_port
    next = if local >= 65_535, do: @first_local_port, else: local + 1
    key = {state.guest_ip, port, state.gateway_ip, local}
    {:ok, conn} = start_conn(state, key, :connect)
    {:reply, {:ok, conn}, track(%{state | next_port: next}, key, conn)}
  end

  def handle_call(:up?, _from, state), do: {:reply, state.socket != nil, state}

  @impl true
  def handle_info({:link_up, socket}, state) do
    # A reconnecting VMM replaces the old cable; connections on it are gone.
    state = drop_socket(state)
    :inet.setopts(socket, active: @frames_per_wakeup, sndbuf: 1_048_576, recbuf: 1_048_576, send_timeout: 30_000)
    {:noreply, %{state | socket: socket}}
  end

  def handle_info({:tcp, socket, frame}, %{socket: socket} = state) do
    if state.pcap, do: capture(state.pcap, frame)
    {:noreply, handle_frame(state, frame)}
  end

  def handle_info({:tcp_passive, socket}, %{socket: socket} = state) do
    :inet.setopts(socket, active: @frames_per_wakeup)
    {:noreply, state}
  end

  def handle_info({:tcp_closed, socket}, %{socket: socket} = state), do: {:noreply, drop_socket(state)}
  def handle_info({:tcp_error, socket, _reason}, %{socket: socket} = state), do: {:noreply, drop_socket(state)}

  def handle_info({:EXIT, pid, _reason}, state) do
    case Map.pop(state.keys, pid) do
      {nil, _keys} -> {:noreply, state}
      {key, keys} -> {:noreply, untrack_udp(%{state | keys: keys, conns: Map.delete(state.conns, key)}, key)}
    end
  end

  def handle_info(_other, state), do: {:noreply, state}

  @impl true
  def terminate(_reason, state) do
    :gen_tcp.close(state.listener)
    File.rm(state.path)
    :ok
  end

  defp drop_socket(%{socket: nil} = state), do: state

  defp drop_socket(state) do
    :gen_tcp.close(state.socket)
    for pid <- Map.keys(state.keys), do: Process.exit(pid, :shutdown)
    %{state | socket: nil, conns: %{}, keys: %{}, udp_endpoints: 0}
  end

  defp handle_frame(state, frame) do
    case Packet.parse(frame) do
      {:tcp, ip, tcp} ->
        handle_tcp(state, ip, tcp)

      {:arp_request, arp} ->
        handle_arp(state, arp)

      {:udp, ip, %{dst_port: 53} = udp} ->
        handle_dns(state, ip, udp)

      {:udp, _ip, %{src_port: 68, dst_port: 67} = udp} ->
        handle_dhcp(state, udp)

      {:udp, ip, %{dst_port: 123} = udp} ->
        handle_ntp(state, ip, udp)

      {:udp, ip, udp} ->
        handle_udp(state, ip, udp)

      # Only the gateway answers pings. ICMP is not relayed, and answering
      # for every address would tell the guest all of them are a
      # millisecond away: tailscale, finding UDP blocked, measures its
      # relays by ping and would pick one at random.
      {:icmp_echo, %{dst: dst} = ip, echo} when dst == state.gateway_ip ->
        reply(state, Packet.icmp_echo_reply_frame(@gateway_mac, state.guest_mac, ip.dst, ip.src, echo))

      _other ->
        state
    end
  end

  # Gratuitous and duplicate-address probes must go unanswered, or the
  # guest concludes its own address is taken.
  defp handle_arp(state, %{spa: spa, tpa: tpa} = arp)
       when tpa != spa and tpa != state.guest_ip and spa != <<0, 0, 0, 0>>,
       do: reply(state, Packet.arp_reply(@gateway_mac, tpa, arp.sha, spa))

  defp handle_arp(state, _arp), do: state

  # Connections are told apart by the guest address they come from too: a
  # guest may give its programs addresses of their own in its subnet, so
  # what each sends can be told apart (Horizon.origin/2). Anything else
  # it sends from is dropped.
  defp handle_tcp(state, ip, tcp) do
    key = {ip.src, tcp.src_port, ip.dst, tcp.dst_port}

    if guest_address?(state, ip.src), do: handle_guest_tcp(state, key, ip, tcp), else: state
  end

  defp handle_guest_tcp(state, key, ip, tcp) do
    case state.conns do
      %{^key => conn} ->
        Conn.segment(conn, tcp)
        state

      _none ->
        cond do
          :syn in tcp.flags and :ack not in tcp.flags ->
            accept_syn(state, key, tcp)

          :rst in tcp.flags ->
            state

          true ->
            refuse(state, ip, tcp)
        end
    end
  end

  # A connection that cannot be started (its preroute raised) is one SYN
  # unanswered, not the end of the guest's whole network.
  defp accept_syn(state, key, tcp) do
    case start_conn(state, key, {:accept, tcp, state.router}) do
      {:ok, conn} -> track(state, key, conn)
      {:error, _reason} -> state
    end
  end

  # The guest's own address, or another in its subnet that is neither the
  # gateway, the network nor the broadcast address.
  defp guest_address?(state, address) do
    <<a::32>> = address
    <<guest::32>> = state.guest_ip
    <<mask::32>> = state.netmask
    host = Bitwise.band(a, Bitwise.bnot(mask))

    address == state.guest_ip or
      (Bitwise.band(a, mask) == Bitwise.band(guest, mask) and address != state.gateway_ip and
         host != 0 and host != Bitwise.band(Bitwise.bnot(mask), 0xFFFFFFFF))
  end

  defp start_conn(state, {guest_ip, guest_port, remote_ip, remote_port}, mode) do
    Conn.start_link(
      link: wire(state),
      session: state.session,
      guest_ip: guest_ip,
      guest_port: guest_port,
      remote_ip: remote_ip,
      remote_port: remote_port,
      preroute: state.preroute,
      mode: mode
    )
  end

  defp track(state, key, conn),
    do: %{state | conns: Map.put(state.conns, key, conn), keys: Map.put(state.keys, conn, key)}

  defp refuse(state, ip, tcp) do
    segment = %{src_port: tcp.dst_port, dst_port: tcp.src_port, seq: tcp.ack, ack: 0, flags: [:rst], window: 0}
    reply(state, Packet.tcp_frame(@gateway_mac, state.guest_mac, ip.dst, ip.src, segment))
  end

  # Relayed only when the link has a `:datagram` function, from an address
  # the guest may send from, by one `Horizon.Net.Udp` per guest endpoint.
  defp handle_udp(%{datagram: nil} = state, _ip, _udp), do: state

  defp handle_udp(state, ip, udp) do
    key = {:udp, ip.src, udp.src_port}

    cond do
      not guest_address?(state, ip.src) ->
        state

      pid = state.conns[key] ->
        Udp.datagram(pid, ip.dst, udp.dst_port, udp.payload)
        state

      state.udp_endpoints >= @max_udp_endpoints ->
        state

      true ->
        case Udp.start_link(
               link: wire(state),
               decide: state.datagram,
               session: state.session,
               guest_ip: ip.src,
               guest_port: udp.src_port
             ) do
          {:ok, pid} ->
            Udp.datagram(pid, ip.dst, udp.dst_port, udp.payload)
            %{track(state, key, pid) | udp_endpoints: state.udp_endpoints + 1}

          {:error, _reason} ->
            state
        end
    end
  end

  defp untrack_udp(state, {:udp, _ip, _port}), do: %{state | udp_endpoints: state.udp_endpoints - 1}
  defp untrack_udp(state, _key), do: state

  defp handle_dns(state, ip, udp) do
    %{guest_mac: guest_mac, session: session} = state
    wire = wire(state)

    Task.start(fn ->
      with {:ok, answer} <- Dns.answer(session, udp.payload) do
        frame = Packet.udp_frame(@gateway_mac, guest_mac, ip.dst, ip.src, 53, udp.src_port, answer)
        transmit(wire, frame)
      end
    end)

    state
  end

  defp handle_dhcp(state, udp) do
    config = Map.take(state, [:guest_ip, :gateway_ip, :netmask, :mtu, :lease_seconds])

    case Dhcp.answer(udp.payload, config) do
      {:reply, %{dst_ip: dst_ip, broadcast?: broadcast?, payload: payload}} ->
        dst_mac = if broadcast?, do: <<0xFFFFFFFFFFFF::48>>, else: state.guest_mac
        reply(state, Packet.udp_frame(@gateway_mac, dst_mac, state.gateway_ip, dst_ip, 67, 68, payload))

      :ignore ->
        state
    end
  end

  # Answered as whatever address it was sent to: see `Horizon.Net.Sntp`.
  defp handle_ntp(state, ip, udp) do
    case Sntp.answer(udp.payload, System.os_time(:nanosecond)) do
      {:ok, answer} ->
        reply(state, Packet.udp_frame(@gateway_mac, state.guest_mac, ip.dst, ip.src, 123, udp.src_port, answer))

      :ignore ->
        state
    end
  end

  defp reply(state, frame) do
    transmit(wire(state), frame)
    state
  end

  defp wire(state),
    do: %{socket: state.socket, pcap: state.pcap, guest_mac: state.guest_mac, gateway_mac: @gateway_mac, mtu: state.mtu}
end
