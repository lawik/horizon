defmodule Horizon.Net.Conn do
  @moduledoc """
  One TCP connection with the guest, terminated here and bridged to a
  socket on the host.

  The guest believes it is talking to whatever address it dialled. This
  process plays that address: it completes the handshake, collects the
  first bytes the guest sends, asks the router where the connection
  should really go (see `Horizon.Net.Sniff` and
  `Horizon.Proxy.Router`), and from then on copies bytes between the
  guest's TCP stream and an ordinary host socket. That host socket is the
  seam the rest of the system builds on: whatever terminates TCP for the
  guest, the proxy only ever sees host sockets.

  The same process serves connections opened from the host towards the
  guest (`mode: :connect`), which is how SSH gets in.

  When the link has a `preroute` function, a connection can be decided
  before the handshake, from what the guest resolved the address as.
  Passed through, it is connected upstream first and only then accepted,
  so the guest sees the real server's latency and a real refusal; refused,
  the guest's SYN is reset. The first bytes are still classified, after
  the fact, for the record and for a late refusal (see
  `Horizon.Proxy.Router.preroute/1`).

  The link to the guest is a local socket: it does not lose, reorder or
  corrupt frames. So there is no congestion control and no out-of-order
  reassembly, only flow control in both directions and a coarse
  retransmit timer as a backstop.
  """

  use GenServer, restart: :temporary

  import Bitwise

  alias Horizon.Net.Link
  alias Horizon.Net.Packet
  alias Horizon.Net.Sniff

  require Logger

  @type link :: %{
          socket: port(),
          pcap: IO.device() | nil,
          guest_mac: Packet.mac(),
          gateway_mac: Packet.mac(),
          mtu: pos_integer()
        }

  @type route ::
          {:connect, :inet.socket_address() | charlist(), :inet.port_number(), (port() -> any()) | nil}
          | :reject

  @typedoc """
  What a link's `preroute` answers for a connection the guest is opening:
  decide on its first bytes (`:sniff`), refuse it now, or connect it as it
  is, with a function that is shown the connection once classified and
  may still refuse it.
  """
  @type preroute ::
          :sniff
          | :reject
          | {:connect, :inet.socket_address(), :inet.port_number(), (map() -> :ok | :reject)}

  # How much guest data may sit here waiting for the host socket.
  @receive_buffer 1_048_576
  # Stop reading the host socket while this much is queued for the guest.
  @send_buffer 524_288
  @window_shift 7
  @sniff_timeout 300
  @sniff_limit 20_000
  @connect_timeout 15_000
  @rto_initial 250
  @rto_max 4_000
  # The least a guest's segment size is taken to be, whatever it offers.
  @min_mss 88
  @max_retries 10
  @linger 60_000

  defstruct [
    :link,
    :guest_ip,
    :guest_port,
    :remote_ip,
    :remote_port,
    # The router; for a connection passed through before its first bytes,
    # `{:observe, fun}`, shown them once classified (see accept_syn/2).
    :router,
    :session,
    :state,
    :phase,
    :host,
    :writer,
    :rcv_next,
    :snd_una,
    :snd_next,
    :fin_seq,
    :rto_timer,
    snd_window: 0,
    snd_shift: 0,
    rcv_shift: 0,
    mss: 536,
    out: <<>>,
    # The first bytes, while sniffing or observing.
    sniffed: <<>>,
    pending_writes: 0,
    host_eof?: false,
    host_paused?: true,
    guest_fin?: false,
    fin_acked?: false,
    writer_done?: false,
    lingering?: false,
    retries: 0,
    rto: @rto_initial
  ]

  @doc """
  Starts a connection process.

  Options: `:link`, `:session`, `:guest_ip`, `:guest_port`, `:remote_ip`,
  `:remote_port`, `:preroute` (optional, see the moduledoc), and `:mode`,
  either `{:accept, syn, router}` for a
  connection the guest opened with the segment `syn`, or `:connect` for
  one opened from the host, whose socket follows in a `{:host_socket,
  socket}` message once this process owns it.
  """
  @spec start_link(keyword()) :: GenServer.on_start()
  def start_link(opts), do: GenServer.start_link(__MODULE__, opts)

  @doc "Hands the connection a segment the guest sent on it."
  @spec segment(pid(), Packet.tcp()) :: :ok
  def segment(pid, tcp) do
    send(pid, {:segment, tcp})
    :ok
  end

  @impl true
  def init(opts) do
    state = %__MODULE__{
      link: Keyword.fetch!(opts, :link),
      session: Keyword.get(opts, :session),
      guest_ip: Keyword.fetch!(opts, :guest_ip),
      guest_port: Keyword.fetch!(opts, :guest_port),
      remote_ip: Keyword.fetch!(opts, :remote_ip),
      remote_port: Keyword.fetch!(opts, :remote_port)
    }

    iss = :rand.uniform(0xFFFFFFFF) - 1
    state = %{state | snd_una: iss, snd_next: iss}

    case Keyword.fetch!(opts, :mode) do
      {:accept, syn, router} ->
        state = %{state | router: router, state: :syn_received, rcv_next: seq_add(syn.seq, 1)}
        {:ok, state |> learn_options(syn) |> accept_syn(Keyword.get(opts, :preroute))}

      :connect ->
        {:ok, %{state | state: :awaiting_socket, phase: :bridged}}
    end
  end

  # Without a preroute, or when it cannot decide yet, the handshake is
  # completed here and the connection routed on its first bytes.
  defp accept_syn(state, nil), do: send_syn(state)

  defp accept_syn(state, preroute) do
    case preroute.(flow(state, :unknown, %{})) do
      :sniff ->
        send_syn(state)

      :reject ->
        send(self(), :refuse)
        %{state | phase: :rejected}

      {:connect, address, port, observer} ->
        parent = self()
        spawn_link(fn -> send(parent, {:connected, connect(address, port, nil, parent)}) end)
        %{state | phase: :connecting_first, router: {:observe, observer}}
    end
  end

  ## Segments from the guest

  @impl true
  def handle_info({:segment, tcp}, state) do
    if :rst in tcp.flags do
      {:stop, :normal, state}
    else
      state |> handle_segment(tcp) |> continue()
    end
  end

  ## The host socket

  def handle_info({:host_socket, socket}, %{state: :awaiting_socket} = state) do
    state = %{state | host: socket, state: :syn_sent}
    {:noreply, send_syn(state)}
  end

  def handle_info({:tcp, socket, data}, %{host: socket} = state) do
    state = %{state | out: state.out <> data, host_paused?: true}
    state |> transmit() |> continue()
  end

  # A host that hangs up before the guest has answered the SYN has
  # nothing to say to it; without this the guest would be left holding a
  # connection nobody is on the other end of.
  def handle_info({:tcp_closed, socket}, %{host: socket, state: :syn_sent} = state), do: {:stop, :normal, state}

  def handle_info({:tcp_closed, socket}, %{host: socket} = state) do
    %{state | host_eof?: true, host_paused?: true} |> transmit() |> continue()
  end

  def handle_info({:tcp_error, socket, _reason}, %{host: socket} = state), do: abort(state)

  def handle_info({:written, bytes}, state) do
    was_closed? = window_field(state) == 0
    state = %{state | pending_writes: state.pending_writes - bytes}
    # The guest stops sending at a zero window and only resumes when told.
    state = if was_closed? and window_field(state) > 0, do: send_ack(state), else: state
    {:noreply, state}
  end

  def handle_info(:writer_done, state), do: continue(%{state | writer_done?: true})
  def handle_info({:write_error, _reason}, state), do: abort(state)

  ## Routing

  def handle_info(:sniff_timeout, %{phase: :sniffing} = state), do: {:noreply, route(state, :unknown)}
  def handle_info(:sniff_timeout, state), do: {:noreply, state}

  # Connected upstream before the guest's SYN was answered: answer it now.
  def handle_info({:connected, {:ok, socket}}, %{phase: :connecting_first} = state) do
    {:noreply, send_syn(%{state | host: socket, phase: :awaiting_ack})}
  end

  # The server refused or could not be reached: so the guest is told, as
  # it would be by the server itself.
  def handle_info({:connected, {:error, reason}}, %{phase: :connecting_first} = state) do
    Logger.debug("upstream connect failed for #{describe(state)}: #{inspect(reason)}")
    observe(state, flow(state, :unknown, %{}))
    {:stop, :normal, tap(%{state | router: nil}, &send_reset/1)}
  end

  def handle_info(:refuse, %{phase: :rejected} = state) do
    send_reset(state)
    {:stop, :normal, state}
  end

  def handle_info(:observe_timeout, %{router: {:observe, _observer}} = state),
    do: {:noreply, finish_observing(state, :unknown)}

  def handle_info(:observe_timeout, state), do: {:noreply, state}
  def handle_info(:observed_reject, state), do: abort(state)

  def handle_info({:connected, {:ok, socket}}, %{phase: :connecting} = state) do
    state = start_bridge(%{state | host: socket})
    sniffed = state.sniffed
    state = %{state | sniffed: <<>>}
    state = if sniffed == <<>>, do: state, else: deliver(state, sniffed)
    state = if state.guest_fin?, do: tap(state, &send(&1.writer, :shutdown)), else: state
    {:noreply, state}
  end

  def handle_info({:connected, {:error, reason}}, %{phase: :connecting} = state) do
    Logger.debug("upstream connect failed for #{describe(state)}: #{inspect(reason)}")
    abort(state)
  end

  ## Timers

  def handle_info(:rto, state) do
    state = %{state | rto_timer: nil}

    cond do
      not outstanding?(state) ->
        {:noreply, state}

      state.retries >= @max_retries ->
        abort(state)

      true ->
        state = %{state | retries: state.retries + 1, rto: min(state.rto * 2, @rto_max)}
        state |> retransmit() |> continue()
    end
  end

  def handle_info(:linger, state), do: abort(state)

  def handle_info({:EXIT, _pid, _reason}, state), do: {:noreply, state}
  def handle_info(_other, state), do: {:noreply, state}

  @impl true
  def terminate(_reason, state) do
    # A connection that ended before it said anything is still recorded.
    observe(state, flow(state, :unknown, %{}))
    # A normal exit does not take a linked process along, and the writer
    # waits for its next write for good.
    if state.writer, do: Process.exit(state.writer, :shutdown)
    if state.host, do: :gen_tcp.close(state.host)
    :ok
  end

  ## Handshake

  # Waiting on the upstream connect: the guest's retransmitted SYNs wait too.
  defp handle_segment(%{state: :syn_received, phase: phase} = state, _tcp)
       when phase in [:connecting_first, :rejected],
       do: state

  defp handle_segment(%{state: :syn_received, phase: :awaiting_ack} = state, tcp) do
    cond do
      :syn in tcp.flags ->
        send_syn(state)

      :ack in tcp.flags and tcp.ack == state.snd_next ->
        Process.send_after(self(), :observe_timeout, @sniff_timeout)

        state
        |> cancel_rto()
        |> Map.merge(%{state: :established, snd_una: tcp.ack})
        |> update_window(tcp)
        |> start_bridge()
        |> handle_segment(tcp)

      true ->
        state
    end
  end

  defp handle_segment(%{state: :syn_received} = state, tcp) do
    cond do
      :syn in tcp.flags ->
        send_syn(state)

      :ack in tcp.flags and tcp.ack == state.snd_next ->
        # A client that speaks first does so at once; one that waits for
        # the server to speak is routed without a name when this fires.
        Process.send_after(self(), :sniff_timeout, @sniff_timeout)

        state
        |> cancel_rto()
        |> Map.merge(%{state: :established, phase: :sniffing, snd_una: tcp.ack})
        |> update_window(tcp)
        |> handle_segment(tcp)

      true ->
        state
    end
  end

  defp handle_segment(%{state: :syn_sent} = state, tcp) do
    if :syn in tcp.flags and :ack in tcp.flags and tcp.ack == state.snd_next do
      state
      |> cancel_rto()
      |> Map.merge(%{state: :established, snd_una: tcp.ack, rcv_next: seq_add(tcp.seq, 1)})
      |> learn_options(tcp)
      |> update_window(tcp)
      |> start_bridge()
      |> send_ack()
    else
      state
    end
  end

  ## Established

  defp handle_segment(%{state: :established} = state, tcp) do
    state = if :ack in tcp.flags, do: handle_ack(state, tcp), else: state
    {state, ack_needed?} = handle_payload(state, tcp)
    before = state.snd_next
    state = transmit(state)
    # Any data segment just sent carried the acknowledgement already.
    if ack_needed? and state.snd_next == before, do: send_ack(state), else: state
  end

  defp handle_segment(state, _tcp), do: state

  defp handle_ack(state, tcp) do
    acked = seq_diff(tcp.ack, state.snd_una)
    in_flight = seq_diff(state.snd_next, state.snd_una)

    if acked > 0 and acked <= max(in_flight, sent_limit(state)) do
      fin_acked? = state.fin_seq != nil and tcp.ack == seq_add(state.fin_seq, 1)
      data_acked = min(if(fin_acked?, do: acked - 1, else: acked), byte_size(state.out))
      out = binary_part(state.out, data_acked, byte_size(state.out) - data_acked)

      snd_next =
        if seq_diff(state.snd_next, tcp.ack) < 0, do: tcp.ack, else: state.snd_next

      state
      |> cancel_rto()
      |> Map.merge(%{
        snd_una: tcp.ack,
        snd_next: snd_next,
        out: out,
        fin_acked?: state.fin_acked? or fin_acked?,
        retries: 0,
        rto: @rto_initial
      })
      |> update_window(tcp)
      |> resume_host()
    else
      if acked == 0, do: update_window(state, tcp), else: state
    end
  end

  # After a retransmit rewinds snd_next, an acknowledgement may cover
  # bytes beyond it that an earlier transmission delivered.
  defp sent_limit(state), do: byte_size(state.out) + if(state.fin_seq, do: 1, else: 0)

  defp update_window(state, tcp), do: %{state | snd_window: tcp.window <<< state.snd_shift}

  defp handle_payload(state, tcp) do
    size = byte_size(tcp.payload)
    offset = seq_diff(state.rcv_next, tcp.seq)

    {state, ack_needed?} =
      cond do
        size == 0 ->
          {state, false}

        offset >= 0 and offset < size ->
          fresh = binary_part(tcp.payload, offset, size - offset)
          state = %{state | rcv_next: seq_add(state.rcv_next, byte_size(fresh))}
          {accept(state, fresh), true}

        true ->
          # A duplicate, or a segment from beyond a gap: say what is expected.
          {state, true}
      end

    if :fin in tcp.flags and seq_add(tcp.seq, size) == state.rcv_next and not state.guest_fin? do
      {handle_fin(state), true}
    else
      {state, ack_needed?}
    end
  end

  # The guest is done sending. That is passed on to the host socket once
  # everything before it has been written.
  defp handle_fin(state) do
    state = %{state | rcv_next: seq_add(state.rcv_next, 1), guest_fin?: true}
    if state.writer, do: send(state.writer, :shutdown)
    if state.phase == :sniffing, do: route(state, :unknown), else: state
  end

  defp accept(%{phase: :sniffing} = state, data) do
    sniffed = state.sniffed <> data

    case Sniff.classify(sniffed) do
      :more when byte_size(sniffed) < @sniff_limit -> %{state | sniffed: sniffed}
      :more -> route(%{state | sniffed: sniffed}, :unknown)
      result -> route(%{state | sniffed: sniffed}, result)
    end
  end

  defp accept(%{phase: :connecting} = state, data), do: %{state | sniffed: state.sniffed <> data}
  # Passed through before its first bytes were seen: they go straight on,
  # and a copy is classified for the record.
  defp accept(%{phase: :bridged, router: {:observe, _observer}} = state, data) do
    state = deliver(state, data)
    observed = state.sniffed <> data

    case Sniff.classify(observed) do
      :more when byte_size(observed) < @sniff_limit -> %{state | sniffed: observed}
      :more -> finish_observing(state, :unknown)
      result -> finish_observing(state, result)
    end
  end

  defp accept(%{phase: :bridged} = state, data), do: deliver(state, data)
  # Refused, and reset already: what the guest had sent by then is dropped.
  defp accept(%{phase: :rejected} = state, _data), do: state

  defp finish_observing(state, classification) do
    {kind, details} =
      case classification do
        {kind, details} -> {kind, details}
        :unknown -> {:unknown, %{}}
      end

    if observe(state, flow(state, kind, details)) == :reject, do: send(self(), :observed_reject)
    %{state | router: nil, sniffed: <<>>}
  end

  defp observe(%{router: {:observe, observer}}, flow), do: observer.(flow)
  defp observe(_state, _flow), do: :ok

  defp deliver(state, data) do
    send(state.writer, {:write, data})
    %{state | pending_writes: state.pending_writes + byte_size(data)}
  end

  ## Routing and the bridge

  defp route(%{phase: :sniffing} = state, classification) do
    {kind, details} =
      case classification do
        {kind, details} -> {kind, details}
        :unknown -> {:unknown, %{}}
      end

    case state.router.(flow(state, kind, details)) do
      {:connect, address, port, on_connect} ->
        parent = self()
        spawn_link(fn -> send(parent, {:connected, connect(address, port, on_connect, parent)}) end)
        %{state | phase: :connecting}

      :reject ->
        send_reset(state)
        send(self(), :linger)
        %{state | phase: :rejected}
    end
  end

  defp flow(state, kind, details) do
    %{
      session: state.session,
      kind: kind,
      host: details[:host],
      alpn: details[:alpn] || [],
      dst_ip: state.remote_ip,
      dst_port: state.remote_port,
      guest_ip: state.guest_ip,
      guest_port: state.guest_port,
      origin: Horizon.origin(state.session, List.to_tuple(:binary.bin_to_list(state.guest_ip))),
      conn: self()
    }
  end

  # Runs in a process of its own, so a slow connect does not keep the
  # guest's segments waiting. `on_connect` sees the socket before any of
  # the guest's bytes are sent on it.
  defp connect(address, port, on_connect, owner) do
    options = [:binary, active: false, nodelay: true, exit_on_close: false, send_timeout: 30_000]

    with {:ok, socket} <- :gen_tcp.connect(address, port, options, @connect_timeout) do
      if on_connect, do: on_connect.(socket)

      # The connection may be over by now: the guest reset it meanwhile.
      case :gen_tcp.controlling_process(socket, owner) do
        :ok ->
          {:ok, socket}

        {:error, reason} ->
          :gen_tcp.close(socket)
          {:error, reason}
      end
    end
  end

  defp start_bridge(state) do
    Process.flag(:trap_exit, true)
    parent = self()
    socket = state.host
    writer = spawn_link(fn -> writer_loop(socket, parent) end)
    resume_host(%{state | phase: :bridged, writer: writer})
  end

  # Writes to the host socket block when the far end is slow. Doing them
  # in a process of their own keeps this one answering the guest, and the
  # byte counts it reports back are what the advertised window is made of.
  defp writer_loop(socket, parent) do
    receive do
      {:write, data} ->
        case :gen_tcp.send(socket, data) do
          :ok ->
            send(parent, {:written, byte_size(data)})
            writer_loop(socket, parent)

          {:error, reason} ->
            send(parent, {:write_error, reason})
        end

      :shutdown ->
        :gen_tcp.shutdown(socket, :write)
        send(parent, :writer_done)
    end
  end

  defp resume_host(%{host: socket, host_paused?: true, host_eof?: false, phase: :bridged} = state)
       when socket != nil and byte_size(state.out) < @send_buffer do
    :inet.setopts(socket, active: :once)
    %{state | host_paused?: false}
  end

  defp resume_host(state), do: state

  ## Output

  defp transmit(%{state: :established} = state) do
    sent = seq_diff(state.snd_next, state.snd_una)
    sent = if state.fin_seq != nil and sent > byte_size(state.out), do: byte_size(state.out), else: sent
    state = send_data(state, sent)

    state =
      if state.host_eof? and state.fin_seq == nil and seq_diff(state.snd_next, state.snd_una) == byte_size(state.out) do
        emit(state, [:fin, :ack], state.snd_next, <<>>)
        %{state | fin_seq: state.snd_next, snd_next: seq_add(state.snd_next, 1)}
      else
        state
      end

    state |> resume_host() |> arm_rto()
  end

  defp transmit(state), do: state

  defp send_data(state, sent) do
    unsent = byte_size(state.out) - sent
    room = state.snd_window - sent

    if unsent > 0 and room > 0 do
      size = Enum.min([unsent, room, state.mss])
      flags = if size == unsent, do: [:ack, :psh], else: [:ack]
      emit(state, flags, state.snd_next, binary_part(state.out, sent, size))
      send_data(%{state | snd_next: seq_add(state.snd_next, size)}, sent + size)
    else
      state
    end
  end

  defp retransmit(%{state: :established} = state) do
    state = %{state | snd_next: state.snd_una, fin_seq: if(state.fin_acked?, do: state.fin_seq)}
    # A window that closed and whose reopening was missed would stall
    # forever; one byte past it draws out a fresh advertisement.
    state = if state.snd_window == 0, do: %{state | snd_window: 1}, else: state
    transmit(state)
  end

  defp retransmit(state), do: send_syn(%{state | snd_next: state.snd_una})

  defp send_syn(state) do
    flags = if state.state == :syn_received, do: [:syn, :ack], else: [:syn]
    options = %{mss: state.link.mtu - 40, wscale: @window_shift}
    options = if state.state == :syn_received and state.rcv_shift == 0, do: Map.delete(options, :wscale), else: options
    state = if state.state == :syn_sent, do: %{state | rcv_shift: @window_shift}, else: state

    frame =
      frame(state, %{
        seq: state.snd_una,
        ack: state.rcv_next || 0,
        flags: flags,
        window: min(@receive_buffer, 0xFFFF),
        options: options
      })

    Link.transmit(state.link, frame)
    arm_rto(%{state | snd_next: seq_add(state.snd_una, 1)})
  end

  # Window scaling is only in effect when both ends offered it.
  defp learn_options(state, tcp) do
    # A segment size of nothing would have transmit/1 send empty segments
    # without end.
    mss = (tcp.options[:mss] || 536) |> max(@min_mss) |> min(state.link.mtu - 40)

    case {state.state, tcp.options[:wscale]} do
      {_any, nil} -> %{state | mss: mss, snd_shift: 0, rcv_shift: 0}
      {_any, shift} -> %{state | mss: mss, snd_shift: shift, rcv_shift: @window_shift}
    end
  end

  defp send_ack(state) do
    emit(state, [:ack], state.snd_next, <<>>)
    state
  end

  defp send_reset(state), do: emit(state, [:rst, :ack], state.snd_next, <<>>)

  defp emit(state, flags, seq, payload) do
    frame = frame(state, %{seq: seq, ack: state.rcv_next, flags: flags, window: window_field(state), payload: payload})
    Link.transmit(state.link, frame)
  end

  defp frame(state, segment) do
    segment = Map.merge(segment, %{src_port: state.remote_port, dst_port: state.guest_port})
    Packet.tcp_frame(state.link.gateway_mac, state.link.guest_mac, state.remote_ip, state.guest_ip, segment)
  end

  defp window_field(state) do
    space = max(@receive_buffer - state.pending_writes - held(state), 0)
    min(space >>> state.rcv_shift, 0xFFFF)
  end

  # Bytes kept back from the host socket. While observing, the first bytes
  # in `sniffed` are a copy of what was written already.
  defp held(%{phase: :bridged}), do: 0
  defp held(state), do: byte_size(state.sniffed)

  ## Timers and lifecycle

  defp outstanding?(%{state: :established} = state),
    do: state.out != <<>> or (state.fin_seq != nil and not state.fin_acked?)

  defp outstanding?(state), do: state.state in [:syn_received, :syn_sent]

  defp arm_rto(%{rto_timer: nil} = state) do
    if outstanding?(state), do: %{state | rto_timer: Process.send_after(self(), :rto, state.rto)}, else: state
  end

  defp arm_rto(state), do: state

  defp cancel_rto(%{rto_timer: nil} = state), do: state

  defp cancel_rto(state) do
    Process.cancel_timer(state.rto_timer)
    %{state | rto_timer: nil}
  end

  # Both directions are finished once the guest has our FIN and we have
  # passed the guest's on. A guest that never closes its half after ours
  # is given a while and then reset.
  defp continue(state) do
    cond do
      state.fin_acked? and state.guest_fin? and state.writer_done? ->
        {:stop, :normal, state}

      state.fin_acked? and not state.guest_fin? and not state.lingering? ->
        Process.send_after(self(), :linger, @linger)
        {:noreply, %{state | lingering?: true}}

      true ->
        {:noreply, state}
    end
  end

  defp abort(state) do
    if state.rcv_next, do: send_reset(state)
    {:stop, :normal, state}
  end

  defp describe(state),
    do: "#{Packet.format_ip(state.remote_ip)}:#{state.remote_port}"

  defp seq_add(seq, n), do: seq + n &&& 0xFFFFFFFF

  # Signed distance from `b` to `a` in sequence space.
  defp seq_diff(a, b) do
    diff = a - b &&& 0xFFFFFFFF
    if diff >= 0x80000000, do: diff - 0x100000000, else: diff
  end
end
