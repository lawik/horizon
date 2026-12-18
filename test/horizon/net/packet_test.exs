defmodule Horizon.Net.PacketTest do
  use ExUnit.Case, async: true

  alias Horizon.Net.Packet

  @guest_mac <<0x52, 0x54, 0, 1, 2, 3>>
  @gateway_mac <<0x52, 0x54, 0, 9, 9, 9>>

  test "a UDP datagram larger than the MTU is cut into IPv4 fragments that add back up to it" do
    payload = :crypto.strong_rand_bytes(4000)
    gateway = <<10, 0, 2, 2>>
    guest = <<10, 0, 2, 15>>

    assert [_one] = Packet.udp_frames(@gateway_mac, @guest_mac, gateway, guest, 51_820, 40_000, "small", 1500)

    frames = Packet.udp_frames(@gateway_mac, @guest_mac, gateway, guest, 51_820, 40_000, payload, 1500)
    assert length(frames) == 3

    {data, ids} =
      Enum.reduce(frames, {<<>>, []}, fn frame, {data, ids} ->
        frame = IO.iodata_to_binary(frame)
        assert byte_size(frame) <= 14 + 1500

        <<_eth::binary-14, header::binary-20, chunk::binary>> = frame

        <<0x45, 0, total::16, id::16, 0::1, df::1, _more::1, offset::13, _ttl, 17, _sum::16, _addresses::binary>> =
          header

        assert df == 0
        assert total == 20 + byte_size(chunk)
        assert Packet.checksum(header) == 0
        assert offset * 8 == byte_size(data)
        {data <> chunk, [id | ids]}
      end)

    assert ids |> Enum.uniq() |> length() == 1
    assert <<51_820::16, 40_000::16, length::16, 0::16, ^payload::binary>> = data
    assert length == 8 + 4000
  end

  test "checksum matches the worked example in RFC 1071" do
    data = <<0x00, 0x01, 0xF2, 0x03, 0xF4, 0xF5, 0xF6, 0xF7>>
    assert Packet.checksum(data) == Bitwise.bnot(0xDDF2) |> Bitwise.band(0xFFFF)
  end

  test "checksum handles odd lengths and long inputs" do
    data = :binary.copy(<<1, 2, 3>>, 1001)
    assert data |> then(&<<&1::binary, Packet.checksum(&1 <> <<0>>)::16>>) |> is_binary()
    # A packet with its own checksum folded in sums to zero.
    even = :binary.copy(<<0xAB, 0xCD>>, 700)
    assert Packet.checksum(<<even::binary, Packet.checksum(even)::16>>) == 0
  end

  test "a built TCP frame parses back and carries valid checksums" do
    segment = %{
      src_port: 443,
      dst_port: 40_000,
      seq: 0xFFFFFFF0,
      ack: 12,
      flags: [:syn, :ack],
      window: 1000,
      options: %{mss: 1460, wscale: 7},
      payload: "hello"
    }

    frame = IO.iodata_to_binary(Packet.tcp_frame(@gateway_mac, @guest_mac, <<1, 2, 3, 4>>, <<10, 0, 2, 15>>, segment))

    assert {:tcp, %{src: <<1, 2, 3, 4>>, dst: <<10, 0, 2, 15>>}, tcp} = Packet.parse(frame)
    assert tcp.seq == 0xFFFFFFF0
    assert tcp.flags == [:syn, :ack]
    assert tcp.options == %{mss: 1460, wscale: 7}
    assert tcp.payload == "hello"

    <<_ethernet::binary-14, ip_header::binary-20, tcp_segment::binary>> = frame
    assert Packet.checksum(ip_header) == 0
    pseudo = <<1, 2, 3, 4, 10, 0, 2, 15, 0, 6, byte_size(tcp_segment)::16>>
    assert Packet.checksum(pseudo <> tcp_segment) == 0
  end

  test "parses ARP requests and builds the reply" do
    request =
      <<0xFFFFFFFFFFFF::48, @guest_mac::binary, 0x0806::16, 1::16, 0x0800::16, 6, 4, 1::16, @guest_mac::binary, 10, 0,
        2, 15, 0::48, 10, 0, 2, 2>>

    assert {:arp_request, %{sha: @guest_mac, spa: <<10, 0, 2, 15>>, tpa: <<10, 0, 2, 2>>}} = Packet.parse(request)

    reply = Packet.arp_reply(@gateway_mac, <<10, 0, 2, 2>>, @guest_mac, <<10, 0, 2, 15>>)
    assert <<@guest_mac::binary, @gateway_mac::binary, 0x0806::16, _::binary-6, 2::16, _::binary>> = reply
  end

  test "UDP round trip, and padding after the IP length is ignored" do
    frame = Packet.udp_frame(@guest_mac, @gateway_mac, <<10, 0, 2, 15>>, <<10, 0, 2, 2>>, 5000, 53, "query")
    padded = IO.iodata_to_binary([frame, <<0::64>>])
    assert {:udp, _ip, %{src_port: 5000, dst_port: 53, payload: "query"}} = Packet.parse(padded)
  end

  test "fragments and other ethertypes are ignored" do
    assert Packet.parse(<<0::48, 0::48, 0x86DD::16, 0::320>>) == :ignore
    fragment = <<0x45, 0, 40::16, 0::16, 0b001::3, 0::13, 64, 6, 0::16, 1, 1, 1, 1, 2, 2, 2, 2, 0::160>>
    assert Packet.parse(<<0::48, 0::48, 0x0800::16, fragment::binary>>) == :ignore
  end
end
