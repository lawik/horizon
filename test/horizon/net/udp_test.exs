defmodule Horizon.Net.UdpTest do
  use ExUnit.Case, async: true

  alias Horizon.Net.Udp

  @guest_ip <<10, 0, 2, 15>>
  @remote_ip <<93, 184, 216, 34>>

  setup do
    {:ok, server} = :gen_udp.open(0, [:binary, active: false, ip: {127, 0, 0, 1}])
    {:ok, server_port} = :inet.port(server)
    test = self()

    decide = fn flow ->
      unless flow.quiet, do: send(test, {:decided, flow.dst_port})
      {:relay, {127, 0, 0, 1}, server_port}
    end

    link = %{socket: nil, pcap: nil, guest_mac: <<0::48>>, gateway_mac: <<0::48>>, mtu: 1500}
    udp = start_supervised!({Udp, link: link, decide: decide, session: "test", guest_ip: @guest_ip, guest_port: 40_000})
    %{udp: udp, server: server}
  end

  # Six ticks are the three minutes a destination is kept without traffic.
  defp ticks(udp, count) do
    for _ <- 1..count, do: send(udp, :tick)
    _synced = :sys.get_state(udp)
  end

  test "a destination left alone is forgotten, and decided afresh when sent to again", %{udp: udp, server: server} do
    Udp.datagram(udp, @remote_ip, 51_820, "one")
    assert {:ok, {_address, _port, "one"}} = :gen_udp.recv(server, 0, 1_000)
    assert_receive {:decided, 51_820}

    ticks(udp, 6)
    assert :sys.get_state(udp).routes == %{}
    assert :sys.get_state(udp).peers == %{}

    Udp.datagram(udp, @remote_ip, 51_820, "two")
    assert {:ok, {_address, _port, "two"}} = :gen_udp.recv(server, 0, 1_000)
    assert_receive {:decided, 51_820}
  end

  test "a destination in use is kept, and not decided aloud again", %{udp: udp, server: server} do
    Udp.datagram(udp, @remote_ip, 51_820, "one")
    assert_receive {:decided, 51_820}

    for payload <- ["two", "three"] do
      ticks(udp, 5)
      Udp.datagram(udp, @remote_ip, 51_820, payload)
      assert {:ok, {_address, _port, _one}} = :gen_udp.recv(server, 0, 1_000)
    end

    ticks(udp, 1)
    assert map_size(:sys.get_state(udp).routes) == 1
    refute_received {:decided, 51_820}
  end
end
