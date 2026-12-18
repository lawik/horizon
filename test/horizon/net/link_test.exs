defmodule Horizon.Net.LinkTest do
  @moduledoc """
  Drives the network stack the way a VM would: this test is the guest,
  speaking raw frames over the link socket.
  """
  use ExUnit.Case, async: true

  alias Horizon.Net.Link
  alias Horizon.Net.Packet

  @guest_mac <<0x52, 0x54, 0, 1, 2, 3>>
  @guest_ip <<10, 0, 2, 15>>
  @gateway_ip <<10, 0, 2, 2>>
  @remote_ip <<93, 184, 216, 34>>

  setup do
    path = Path.join(System.tmp_dir!(), "gnd-link-#{System.unique_integer([:positive])}.sock")
    {:ok, echo} = :gen_tcp.listen(0, [:binary, active: false, ip: {127, 0, 0, 1}])
    {:ok, echo_port} = :inet.port(echo)
    test = self()

    router = fn flow ->
      send(test, {:routed, flow})

      cond do
        flow.dst_port == 9 -> :reject
        # Slow to refuse, so that what the guest sends meanwhile is waiting.
        flow.dst_port == 10 -> Process.sleep(100) && :reject
        true -> {:connect, {127, 0, 0, 1}, echo_port, nil}
      end
    end

    link =
      start_supervised!(
        {Link,
         socket_path: path,
         session: "test",
         guest_ip: @guest_ip,
         gateway_ip: @gateway_ip,
         guest_mac: @guest_mac,
         router: router}
      )

    {:ok, guest} = :gen_tcp.connect({:local, path}, 0, [:binary, packet: 4, active: false])
    wait_until(fn -> Link.up?(link) end)
    %{guest: guest, link: link, echo: echo}
  end

  test "answers ARP for any address but the guest's own", %{guest: guest} do
    arp = fn target ->
      <<0xFFFFFFFFFFFF::48, @guest_mac::binary, 0x0806::16, 1::16, 0x0800::16, 6, 4, 1::16, @guest_mac::binary,
        @guest_ip::binary, 0::48, target::binary>>
    end

    :ok = :gen_tcp.send(guest, arp.(@guest_ip))
    :ok = :gen_tcp.send(guest, arp.(@remote_ip))
    {:ok, reply} = :gen_tcp.recv(guest, 0, 1_000)

    assert <<@guest_mac::binary, gateway_mac::binary-6, 0x0806::16, _::binary-6, 2::16, gateway_mac::binary-6,
             @remote_ip::binary, _::binary>> = reply
  end

  test "terminates a guest connection, routes it on its first bytes and relays both ways", %{guest: guest, echo: echo} do
    send_tcp(guest, 80, %{seq: 1000, ack: 0, flags: [:syn], options: %{mss: 1460, wscale: 7}})
    syn_ack = recv_tcp(guest)
    assert syn_ack.flags == [:syn, :ack]
    assert syn_ack.ack == 1001
    assert syn_ack.options.mss == 1460

    request = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    send_tcp(guest, 80, %{seq: 1001, ack: syn_ack.seq + 1, flags: [:ack, :psh], payload: request})

    assert_receive {:routed, %{kind: :http, host: "example.com", dst_ip: @remote_ip, dst_port: 80, session: "test"}}
    {:ok, upstream} = :gen_tcp.accept(echo, 1_000)
    assert {:ok, ^request} = :gen_tcp.recv(upstream, byte_size(request), 1_000)

    # Larger than one segment, so it has to be cut up and acknowledged.
    response = :binary.copy("0123456789", 500)
    :ok = :gen_tcp.send(upstream, response)
    :ok = :gen_tcp.close(upstream)

    {received, fin} = collect(guest, 80, syn_ack.seq + 1, 1001 + byte_size(request), <<>>)
    assert received == response

    # The guest closes its half too, and the connection is over.
    send_tcp(guest, 80, %{seq: 1001 + byte_size(request), ack: fin.seq + 1, flags: [:fin, :ack]})
    assert recv_tcp(guest).flags == [:ack]
  end

  test "a rejected route resets the connection", %{guest: guest} do
    send_tcp(guest, 9, %{seq: 5, ack: 0, flags: [:syn]})
    syn_ack = recv_tcp(guest)
    send_tcp(guest, 9, %{seq: 6, ack: syn_ack.seq + 1, flags: [:ack, :psh], payload: "\x00\x01\x02\x03\x04"})
    assert_receive {:routed, %{kind: :unknown, dst_port: 9}}
    assert :rst in recv_until(guest, &(:rst in &1.flags)).flags
  end

  test "data already on its way when a route is refused does not crash the connection", %{guest: guest} do
    send_tcp(guest, 10, %{seq: 5, ack: 0, flags: [:syn]})
    syn_ack = recv_tcp(guest)
    send_tcp(guest, 10, %{seq: 6, ack: syn_ack.seq + 1, flags: [:ack, :psh], payload: "\x00\x01\x02\x03\x04"})
    send_tcp(guest, 10, %{seq: 11, ack: syn_ack.seq + 1, flags: [:ack, :psh], payload: "more"})

    assert_receive {:routed, %{dst_port: 10, conn: conn}}
    ref = Process.monitor(conn)
    assert_receive {:DOWN, ^ref, :process, ^conn, reason}, 1_000
    assert reason == :normal
  end

  test "a connection the guest resets leaves no process behind", %{guest: guest, echo: echo, link: link} do
    send_tcp(guest, 80, %{seq: 1000, ack: 0, flags: [:syn], options: %{mss: 1460}})
    syn_ack = recv_tcp(guest)
    request = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    send_tcp(guest, 80, %{seq: 1001, ack: syn_ack.seq + 1, flags: [:ack, :psh], payload: request})

    assert_receive {:routed, %{conn: conn}}
    {:ok, upstream} = :gen_tcp.accept(echo, 1_000)
    assert {:ok, ^request} = :gen_tcp.recv(upstream, byte_size(request), 1_000)

    {:links, links} = Process.info(conn, :links)
    helpers = for pid <- links, is_pid(pid), pid != link, do: {pid, Process.monitor(pid)}
    assert helpers != []

    send_tcp(guest, 80, %{seq: 1001 + byte_size(request), ack: syn_ack.seq + 1, flags: [:rst]})
    for {pid, ref} <- helpers, do: assert_receive({:DOWN, ^ref, :process, ^pid, _reason}, 1_000)
  end

  @tag timeout: 10_000
  test "a guest that offers no segment size is still sent data", %{guest: guest, echo: echo} do
    send_tcp(guest, 80, %{seq: 1000, ack: 0, flags: [:syn], options: %{mss: 0}})
    syn_ack = recv_tcp(guest)
    request = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    send_tcp(guest, 80, %{seq: 1001, ack: syn_ack.seq + 1, flags: [:ack, :psh], payload: request})

    {:ok, upstream} = :gen_tcp.accept(echo, 1_000)
    :ok = :gen_tcp.send(upstream, "hello")
    :ok = :gen_tcp.close(upstream)

    assert {"hello", _fin} = collect(guest, 80, syn_ack.seq + 1, 1001 + byte_size(request), <<>>)
  end

  test "segments for no known connection are reset", %{guest: guest} do
    send_tcp(guest, 80, %{seq: 77, ack: 88, flags: [:ack], payload: "stray"})
    reset = recv_tcp(guest)
    assert reset.flags == [:rst]
    assert reset.seq == 88
  end

  test "connects from the host to a port on the guest", %{guest: guest, link: link} do
    {:ok, listener} = :gen_tcp.listen(0, [:binary, active: false, ip: {127, 0, 0, 1}])
    {:ok, port} = :inet.port(listener)
    {:ok, client} = :gen_tcp.connect({127, 0, 0, 1}, port, [:binary, active: false])
    {:ok, accepted} = :gen_tcp.accept(listener, 1_000)
    :ok = Link.open(link, 22, accepted)

    {:tcp, ip, syn} = guest |> recv_frame() |> Packet.parse()
    assert ip.src == @gateway_ip
    assert syn.flags == [:syn]
    assert syn.dst_port == 22

    reply = fn segment ->
      segment = Map.merge(%{src_port: 22, dst_port: syn.src_port, window: 65_535}, segment)
      :ok = :gen_tcp.send(guest, Packet.tcp_frame(@guest_mac, <<0::48>>, @guest_ip, @gateway_ip, segment))
    end

    reply.(%{seq: 500, ack: syn.seq + 1, flags: [:syn, :ack], options: %{mss: 1460}})
    assert recv_tcp(guest).flags == [:ack]

    reply.(%{seq: 501, ack: syn.seq + 1, flags: [:ack, :psh], payload: "SSH-2.0-test\r\n"})
    assert {:ok, "SSH-2.0-test\r\n"} = :gen_tcp.recv(client, 0, 1_000)

    :ok = :gen_tcp.send(client, "hello guest")
    assert recv_until(guest, &(&1.payload != "")).payload == "hello guest"
  end

  test "leases the guest its address over DHCP, broadcast while it has none", %{guest: guest} do
    discover = Horizon.DhcpMessages.message(1, broadcast: true)
    :ok = :gen_tcp.send(guest, udp(<<0::32>>, <<255, 255, 255, 255>>, 68, 67, discover))

    assert <<0xFFFFFFFFFFFF::48, _src::binary-6, _rest::binary>> = frame = recv_frame(guest)

    assert {:udp, %{src: @gateway_ip, dst: <<255, 255, 255, 255>>}, %{src_port: 67, dst_port: 68, payload: payload}} =
             Packet.parse(frame)

    offer = Horizon.DhcpMessages.parse(payload)
    assert offer.yiaddr == @guest_ip
    assert offer.options[53] == <<2>>
  end

  test "tells the time to NTP requests, whatever server they were sent to", %{guest: guest} do
    request = <<0::2, 4::3, 3::3, 0::size(39 * 8), 42::64>>
    :ok = :gen_tcp.send(guest, udp(@guest_ip, @remote_ip, 40_123, 123, request))

    assert {:udp, %{src: @remote_ip, dst: @guest_ip}, %{src_port: 123, dst_port: 40_123, payload: reply}} =
             guest |> recv_frame() |> Packet.parse()

    assert <<0::2, 4::3, 4::3, _::binary-23, 42::64, seconds::32, _::binary>> = reply
    assert_in_delta seconds - 2_208_988_800, System.os_time(:second), 2
  end

  describe "deciding on the SYN (preroute)" do
    setup %{guest: guest, link: link} do
      # The default link has no preroute; these tests get one of their own.
      :gen_tcp.close(guest)
      stop_supervised!(Link)
      _ = link
      :ok
    end

    defp prerouted_link(preroute) do
      path = Path.join(System.tmp_dir!(), "gnd-pre-#{System.unique_integer([:positive])}.sock")
      test = self()

      router = fn flow ->
        send(test, {:routed, flow})
        :reject
      end

      link =
        start_supervised!(
          {Link,
           socket_path: path,
           session: "test",
           guest_ip: @guest_ip,
           gateway_ip: @gateway_ip,
           guest_mac: @guest_mac,
           router: router,
           preroute: preroute},
          id: :prerouted
        )

      {:ok, guest} = :gen_tcp.connect({:local, path}, 0, [:binary, packet: 4, active: false])
      wait_until(fn -> Link.up?(link) end)
      guest
    end

    @tag capture_log: true
    test "a preroute that fails loses that connection, not the link" do
      guest = prerouted_link(fn flow -> if flow.dst_port == 81, do: raise("no answer"), else: :sniff end)

      send_tcp(guest, 81, %{seq: 1, ack: 0, flags: [:syn]})
      send_tcp(guest, 80, %{seq: 1, ack: 0, flags: [:syn]})

      assert %{flags: [:syn, :ack], src_port: 80} = recv_tcp(guest)
    end

    test "connects upstream before answering the SYN, then relays, and records the TLS name" do
      {:ok, upstream} = :gen_tcp.listen(0, [:binary, active: false, ip: {127, 0, 0, 1}])
      {:ok, port} = :inet.port(upstream)
      test = self()

      guest =
        prerouted_link(fn flow ->
          send(test, {:prerouted, flow})

          {:connect, {127, 0, 0, 1}, port,
           fn observed ->
             send(test, {:observed, observed})
             :ok
           end}
        end)

      send_tcp(guest, 443, %{seq: 100, ack: 0, flags: [:syn], options: %{mss: 1460}})
      assert_receive {:prerouted, %{dst_port: 443, kind: :unknown}}
      {:ok, accepted} = :gen_tcp.accept(upstream, 1_000)

      syn_ack = recv_tcp(guest)
      assert syn_ack.flags == [:syn, :ack]
      assert syn_ack.ack == 101

      hello = client_hello("api.example.com")
      send_tcp(guest, 443, %{seq: 101, ack: syn_ack.seq + 1, flags: [:ack, :psh], payload: hello})
      assert {:ok, ^hello} = :gen_tcp.recv(accepted, byte_size(hello), 1_000)
      assert_receive {:observed, %{kind: :tls, host: "api.example.com"}}
      refute_received {:routed, _flow}

      :ok = :gen_tcp.send(accepted, "server hello")
      assert recv_until(guest, &(&1.payload != "")).payload == "server hello"
    end

    test "a server that refuses is a refusal to the guest, with no handshake first" do
      {:ok, closed} = :gen_tcp.listen(0, [:binary, ip: {127, 0, 0, 1}])
      {:ok, port} = :inet.port(closed)
      :gen_tcp.close(closed)

      guest = prerouted_link(fn _flow -> {:connect, {127, 0, 0, 1}, port, fn _ -> :ok end} end)
      send_tcp(guest, 443, %{seq: 100, ack: 0, flags: [:syn]})

      reset = recv_tcp(guest)
      assert :rst in reset.flags
      assert reset.ack == 101
    end

    test "a connection refused on its SYN is reset at once" do
      guest = prerouted_link(fn _flow -> :reject end)
      send_tcp(guest, 22, %{seq: 7, ack: 0, flags: [:syn]})
      reset = recv_tcp(guest)
      assert :rst in reset.flags
      assert reset.ack == 8
    end

    test "a name refused once seen ends the connection already passed through" do
      {:ok, upstream} = :gen_tcp.listen(0, [:binary, active: false, ip: {127, 0, 0, 1}])
      {:ok, port} = :inet.port(upstream)
      guest = prerouted_link(fn _flow -> {:connect, {127, 0, 0, 1}, port, fn _observed -> :reject end} end)

      send_tcp(guest, 443, %{seq: 100, ack: 0, flags: [:syn]})
      syn_ack = recv_tcp(guest)

      send_tcp(guest, 443, %{seq: 101, ack: syn_ack.seq + 1, flags: [:ack, :psh], payload: client_hello("evil.example")})

      assert :rst in recv_until(guest, &(:rst in &1.flags)).flags
    end

    test "when the preroute cannot decide, the connection is routed on its first bytes as before" do
      guest = prerouted_link(fn _flow -> :sniff end)
      send_tcp(guest, 80, %{seq: 1, ack: 0, flags: [:syn]})
      syn_ack = recv_tcp(guest)
      assert syn_ack.flags == [:syn, :ack]

      send_tcp(guest, 80, %{
        seq: 2,
        ack: syn_ack.seq + 1,
        flags: [:ack, :psh],
        payload: "GET / HTTP/1.1\r\nHost: a.example\r\n\r\n"
      })

      assert_receive {:routed, %{kind: :http, host: "a.example"}}
    end
  end

  # A minimal TLS ClientHello carrying a server name.
  defp client_hello(name) do
    sni = <<0::8, byte_size(name)::16, name::binary>>
    sni_ext = <<0::16, byte_size(sni) + 2::16, byte_size(sni)::16, sni::binary>>

    body =
      <<3, 3, 0::256, 0, 2::16, 0x13, 0x01, 1, 0, byte_size(sni_ext)::16, sni_ext::binary>>

    handshake = <<1, byte_size(body)::24, body::binary>>
    <<22, 3, 1, byte_size(handshake)::16, handshake::binary>>
  end

  test "answers pings to the gateway only; others go unanswered rather than faked", %{guest: guest} do
    ping = fn dst ->
      echo = <<0x1234::16, 1::16, "ping">>
      body = <<8, 0, Packet.checksum(<<8, 0, 0::16, echo::binary>>)::16, echo::binary>>
      total = 20 + byte_size(body)
      front = <<0x45, 0, total::16, 0::16, 0b010::3, 0::13, 64, 1>>
      sum = Packet.checksum(<<front::binary, 0::16, @guest_ip::binary, dst::binary>>)

      <<0xFFFFFFFFFFFF::48, @guest_mac::binary, 0x0800::16, front::binary, sum::16, @guest_ip::binary, dst::binary,
        body::binary>>
    end

    :ok = :gen_tcp.send(guest, ping.(@remote_ip))
    assert {:error, :timeout} = :gen_tcp.recv(guest, 0, 300)

    :ok = :gen_tcp.send(guest, ping.(@gateway_ip))
    # An echo reply: IPv4 protocol 1, ICMP type 0, from the gateway.
    assert <<_eth::binary-14, _::binary-9, 1, _::binary-2, @gateway_ip::binary, @guest_ip::binary, 0, 0, _::binary>> =
             recv_frame(guest)
  end

  test "a program with an address of its own in the guest's subnet is told apart, and answered there", %{guest: guest} do
    agent_ip = <<10, 0, 2, 16>>
    segment = %{src_port: 40_001, dst_port: 80, seq: 5000, ack: 0, flags: [:syn], window: 65_535, options: %{mss: 1460}}
    :ok = :gen_tcp.send(guest, Packet.tcp_frame(@guest_mac, <<0::48>>, agent_ip, @remote_ip, segment))

    assert {:tcp, %{dst: ^agent_ip}, %{flags: [:syn, :ack], dst_port: 40_001} = syn_ack} =
             guest |> recv_frame() |> Packet.parse()

    request = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    data = Map.merge(segment, %{seq: 5001, ack: syn_ack.seq + 1, flags: [:ack, :psh], payload: request, options: %{}})
    :ok = :gen_tcp.send(guest, Packet.tcp_frame(@guest_mac, <<0::48>>, agent_ip, @remote_ip, data))

    assert_receive {:routed, %{guest_ip: ^agent_ip, origin: "agent-16", host: "example.com"} = flow}
    assert Horizon.who(flow) == "test/agent-16"
  end

  test "a source address outside the guest's subnet is ignored", %{guest: guest} do
    segment = %{src_port: 40_002, dst_port: 80, seq: 1, ack: 0, flags: [:syn], window: 65_535}
    :ok = :gen_tcp.send(guest, Packet.tcp_frame(@guest_mac, <<0::48>>, <<192, 168, 7, 7>>, @remote_ip, segment))
    assert {:error, :timeout} = :gen_tcp.recv(guest, 0, 300)
  end

  test "UDP other than DNS, DHCP and NTP is dropped when the link relays none", %{guest: guest} do
    :ok = :gen_tcp.send(guest, udp(@guest_ip, @remote_ip, 40_000, 51_820, "handshake"))
    assert {:error, :timeout} = :gen_tcp.recv(guest, 0, 300)
  end

  describe "with a datagram function" do
    setup do
      path = Path.join(System.tmp_dir!(), "gnd-udp-#{System.unique_integer([:positive])}.sock")
      {:ok, server} = :gen_udp.open(0, [:binary, active: false, ip: {127, 0, 0, 1}])
      {:ok, server_port} = :inet.port(server)
      test = self()

      # The guest's UDP to @remote_ip:51820 goes to the local server; the
      # rest is dropped.
      datagram = fn flow ->
        send(test, {:datagram, flow})
        if flow.dst_port == 51_820, do: {:relay, {127, 0, 0, 1}, server_port}, else: :drop
      end

      link =
        start_supervised!(
          {Link,
           socket_path: path,
           session: "test",
           guest_ip: @guest_ip,
           gateway_ip: @gateway_ip,
           guest_mac: @guest_mac,
           router: fn _flow -> :reject end,
           datagram: datagram},
          id: :udp_link
        )

      {:ok, guest} = :gen_tcp.connect({:local, path}, 0, [:binary, packet: 4, active: false])
      wait_until(fn -> Link.up?(link) end)
      %{udp_guest: guest, server: server}
    end

    test "relays both ways, answered as the destination the guest sent to", %{udp_guest: guest, server: server} do
      :ok = :gen_tcp.send(guest, udp(@guest_ip, @remote_ip, 40_000, 51_820, "handshake"))

      assert_receive {:datagram,
                      %{kind: :udp, session: "test", dst_ip: @remote_ip, dst_port: 51_820, guest_port: 40_000}}

      assert {:ok, {{127, 0, 0, 1}, relay_port, "handshake"}} = :gen_udp.recv(server, 0, 1_000)

      :ok = :gen_udp.send(server, {127, 0, 0, 1}, relay_port, "response")

      assert {:udp, %{src: @remote_ip, dst: @guest_ip}, %{src_port: 51_820, dst_port: 40_000, payload: "response"}} =
               guest |> recv_frame() |> Packet.parse()

      # The same endpoint reuses its relay, and is decided once per destination.
      :ok = :gen_tcp.send(guest, udp(@guest_ip, @remote_ip, 40_000, 51_820, "keepalive"))
      assert {:ok, {{127, 0, 0, 1}, ^relay_port, "keepalive"}} = :gen_udp.recv(server, 0, 1_000)
      refute_received {:datagram, _flow}
    end

    test "nothing reaches the guest from where it did not send", %{udp_guest: guest, server: server} do
      :ok = :gen_tcp.send(guest, udp(@guest_ip, @remote_ip, 40_001, 51_820, "hello"))
      assert {:ok, {_address, relay_port, "hello"}} = :gen_udp.recv(server, 0, 1_000)

      {:ok, stranger} = :gen_udp.open(0, [:binary, active: false, ip: {127, 0, 0, 1}])
      :ok = :gen_udp.send(stranger, {127, 0, 0, 1}, relay_port, "unasked")
      assert {:error, :timeout} = :gen_tcp.recv(guest, 0, 300)
    end

    test "a dropped destination is not relayed", %{udp_guest: guest, server: server} do
      :ok = :gen_tcp.send(guest, udp(@guest_ip, @remote_ip, 40_002, 3478, "stun"))
      assert_receive {:datagram, %{dst_port: 3478}}
      assert {:error, :timeout} = :gen_udp.recv(server, 0, 300)
    end
  end

  defp udp(src_ip, dst_ip, src_port, dst_port, payload),
    do: Packet.udp_frame(@guest_mac, <<0xFFFFFFFFFFFF::48>>, src_ip, dst_ip, src_port, dst_port, payload)

  defp send_tcp(guest, dst_port, segment) do
    segment = Map.merge(%{src_port: 40_000, dst_port: dst_port, window: 65_535}, segment)
    :ok = :gen_tcp.send(guest, Packet.tcp_frame(@guest_mac, <<0::48>>, @guest_ip, @remote_ip, segment))
  end

  defp recv_frame(guest) do
    {:ok, frame} = :gen_tcp.recv(guest, 0, 2_000)
    frame
  end

  defp recv_tcp(guest) do
    {:tcp, _ip, tcp} = guest |> recv_frame() |> Packet.parse()
    tcp
  end

  defp recv_until(guest, match?) do
    tcp = recv_tcp(guest)
    if match?.(tcp), do: tcp, else: recv_until(guest, match?)
  end

  # Plays a receiving guest: acknowledges data as it arrives until the FIN.
  defp collect(guest, dst_port, expected_seq, own_seq, acc) do
    tcp = recv_tcp(guest)
    acc = if tcp.seq == expected_seq, do: acc <> tcp.payload, else: acc
    next = expected_seq + byte_size(tcp.payload)

    cond do
      :fin in tcp.flags ->
        send_tcp(guest, dst_port, %{seq: own_seq, ack: next + 1, flags: [:ack]})
        {acc, %{tcp | seq: next}}

      tcp.payload != "" ->
        send_tcp(guest, dst_port, %{seq: own_seq, ack: next, flags: [:ack]})
        collect(guest, dst_port, next, own_seq, acc)

      true ->
        collect(guest, dst_port, next, own_seq, acc)
    end
  end

  defp wait_until(check, attempts \\ 100) do
    cond do
      check.() -> :ok
      attempts == 0 -> flunk("condition never became true")
      true -> Process.sleep(10) && wait_until(check, attempts - 1)
    end
  end
end
