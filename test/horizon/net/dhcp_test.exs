defmodule Horizon.Net.DhcpTest do
  use ExUnit.Case, async: true

  import Horizon.DhcpMessages

  alias Horizon.Net.Dhcp

  @mac <<0x52, 0x54, 0, 1, 2, 3>>
  @config %{
    guest_ip: <<10, 0, 2, 15>>,
    gateway_ip: <<10, 0, 2, 2>>,
    netmask: <<255, 255, 255, 0>>,
    mtu: 1500,
    lease_seconds: 3600
  }

  test "a DISCOVER is offered the guest's address, with the gateway as router, resolver and time server" do
    assert {:reply, reply} = Dhcp.answer(message(1), @config)
    assert reply.broadcast?
    assert reply.dst_ip == <<255, 255, 255, 255>>

    offer = parse(reply.payload)
    assert offer.xid == 0xDEADBEEF
    assert offer.yiaddr == <<10, 0, 2, 15>>
    assert binary_part(offer.chaddr, 0, 6) == @mac

    assert %{
             53 => <<2>>,
             54 => <<10, 0, 2, 2>>,
             1 => <<255, 255, 255, 0>>,
             3 => <<10, 0, 2, 2>>,
             6 => <<10, 0, 2, 2>>,
             42 => <<10, 0, 2, 2>>,
             26 => <<1500::16>>,
             51 => <<3600::32>>,
             58 => <<1800::32>>,
             59 => <<3150::32>>
           } = offer.options
  end

  test "a REQUEST for the guest's address is acknowledged" do
    assert {:reply, reply} = Dhcp.answer(message(3, options: [{50, <<10, 0, 2, 15>>}]), @config)
    ack = parse(reply.payload)
    assert ack.options[53] == <<5>>
    assert ack.yiaddr == <<10, 0, 2, 15>>
  end

  test "a REQUEST for an address remembered from another network is refused, so the client starts over" do
    assert {:reply, reply} = Dhcp.answer(message(3, options: [{50, <<192, 168, 1, 50>>}]), @config)
    assert reply.broadcast?
    nak = parse(reply.payload)
    assert nak.options[53] == <<6>>
    assert nak.yiaddr == <<0::32>>
    refute Map.has_key?(nak.options, 51)
  end

  test "a renewal names its address in ciaddr and is answered to it" do
    assert {:reply, reply} = Dhcp.answer(message(3, ciaddr: <<10, 0, 2, 15>>), @config)
    refute reply.broadcast?
    assert reply.dst_ip == <<10, 0, 2, 15>>
    assert parse(reply.payload).options[53] == <<5>>

    assert {:reply, refused} = Dhcp.answer(message(3, ciaddr: <<172, 16, 0, 9>>), @config)
    assert parse(refused.payload).options[53] == <<6>>
  end

  test "an INFORM gets the configuration but no lease" do
    assert {:reply, reply} = Dhcp.answer(message(8, ciaddr: <<10, 0, 2, 15>>), @config)
    ack = parse(reply.payload)
    assert ack.options[53] == <<5>>
    assert ack.yiaddr == <<0::32>>
    refute Map.has_key?(ack.options, 51)
    assert ack.options[6] == <<10, 0, 2, 2>>
  end

  test "RELEASE, DECLINE and garbage want no answer" do
    assert Dhcp.answer(message(7), @config) == :ignore
    assert Dhcp.answer(message(4), @config) == :ignore
    assert Dhcp.answer("nonsense", @config) == :ignore
  end
end
