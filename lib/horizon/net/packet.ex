defmodule Horizon.Net.Packet do
  @moduledoc """
  Parses and builds the Ethernet, ARP, IPv4, ICMP, UDP and TCP packets
  the userspace network stack exchanges with a guest.

  Only what a guest on a private point-to-point link needs is covered:
  no IPv6, no IP options on output, and IP fragments are reported as
  `:ignore` rather than reassembled. Checksums of inbound packets are
  not verified, since the link is a local socket that cannot corrupt
  them.
  """

  import Bitwise

  @type mac :: <<_::48>>
  @type ip :: <<_::32>>

  @type tcp :: %{
          src_port: 0..65_535,
          dst_port: 0..65_535,
          seq: non_neg_integer(),
          ack: non_neg_integer(),
          flags: [:syn | :ack | :fin | :rst | :psh],
          window: non_neg_integer(),
          options: %{optional(:mss) => pos_integer(), optional(:wscale) => 0..14},
          payload: binary()
        }

  @type parsed ::
          {:arp_request, %{sha: mac(), spa: ip(), tpa: ip()}}
          | {:tcp, %{src: ip(), dst: ip()}, tcp()}
          | {:udp, %{src: ip(), dst: ip()}, %{src_port: integer(), dst_port: integer(), payload: binary()}}
          | {:icmp_echo, %{src: ip(), dst: ip()}, binary()}
          | :ignore

  @ipv4 0x0800
  @arp 0x0806

  @doc "Parses an Ethernet frame from the guest."
  @spec parse(binary()) :: parsed()
  def parse(<<_dst::binary-6, _src::binary-6, @arp::16, arp::binary>>), do: parse_arp(arp)
  def parse(<<_dst::binary-6, _src::binary-6, @ipv4::16, ip::binary>>), do: parse_ipv4(ip)
  def parse(_frame), do: :ignore

  defp parse_arp(
         <<1::16, @ipv4::16, 6, 4, 1::16, sha::binary-6, spa::binary-4, _tha::binary-6, tpa::binary-4, _::binary>>
       ),
       do: {:arp_request, %{sha: sha, spa: spa, tpa: tpa}}

  defp parse_arp(_other), do: :ignore

  defp parse_ipv4(
         <<4::4, ihl::4, _tos, total::16, _id::16, _reserved::1, _df::1, more::1, frag::13, _ttl, proto, _sum::16,
           src::binary-4, dst::binary-4, _::binary>> = packet
       )
       when ihl >= 5 and more == 0 and frag == 0 and byte_size(packet) >= total and total >= ihl * 4 do
    payload = binary_part(packet, ihl * 4, total - ihl * 4)
    parse_l4(proto, %{src: src, dst: dst}, payload)
  end

  defp parse_ipv4(_other), do: :ignore

  defp parse_l4(
         6,
         ip,
         <<src_port::16, dst_port::16, seq::32, ack::32, offset::4, _reserved::6, _urg::1, ack_flag::1, psh::1, rst::1,
           syn::1, fin::1, window::16, _sum::16, _urgent::16, rest::binary>>
       )
       when offset >= 5 and byte_size(rest) >= (offset - 5) * 4 do
    options_size = (offset - 5) * 4
    <<options::binary-size(^options_size), payload::binary>> = rest

    flags =
      for {flag, 1} <- [syn: syn, ack: ack_flag, fin: fin, rst: rst, psh: psh], do: flag

    {:tcp, ip,
     %{
       src_port: src_port,
       dst_port: dst_port,
       seq: seq,
       ack: ack,
       flags: flags,
       window: window,
       options: parse_tcp_options(options, %{}),
       payload: payload
     }}
  end

  defp parse_l4(17, ip, <<src_port::16, dst_port::16, length::16, _sum::16, rest::binary>>)
       when length >= 8 and byte_size(rest) >= length - 8 do
    {:udp, ip, %{src_port: src_port, dst_port: dst_port, payload: binary_part(rest, 0, length - 8)}}
  end

  defp parse_l4(1, ip, <<8, 0, _sum::16, rest::binary>>), do: {:icmp_echo, ip, rest}
  defp parse_l4(_proto, _ip, _payload), do: :ignore

  defp parse_tcp_options(<<0, _::binary>>, acc), do: acc
  defp parse_tcp_options(<<1, rest::binary>>, acc), do: parse_tcp_options(rest, acc)
  defp parse_tcp_options(<<2, 4, mss::16, rest::binary>>, acc), do: parse_tcp_options(rest, Map.put(acc, :mss, mss))

  defp parse_tcp_options(<<3, 3, shift, rest::binary>>, acc),
    do: parse_tcp_options(rest, Map.put(acc, :wscale, min(shift, 14)))

  defp parse_tcp_options(<<_kind, length, rest::binary>>, acc) when length >= 2 and byte_size(rest) >= length - 2 do
    <<_skipped::binary-size(^length - 2), rest::binary>> = rest
    parse_tcp_options(rest, acc)
  end

  defp parse_tcp_options(_other, acc), do: acc

  @doc "An ARP reply telling `target_mac`/`target_ip` that `ip` is at `mac`."
  @spec arp_reply(mac(), ip(), mac(), ip()) :: binary()
  def arp_reply(mac, ip, target_mac, target_ip) do
    <<target_mac::binary, mac::binary, @arp::16, 1::16, @ipv4::16, 6, 4, 2::16, mac::binary, ip::binary,
      target_mac::binary, target_ip::binary>>
  end

  @doc """
  Builds a complete Ethernet frame carrying a TCP segment.

  `segment` takes `:src_port`, `:dst_port`, `:seq`, `:ack`, `:flags`,
  `:window` (the raw 16-bit field), and optionally `:options` (`:mss`,
  `:wscale`) and `:payload`.
  """
  @spec tcp_frame(mac(), mac(), ip(), ip(), map()) :: iodata()
  def tcp_frame(src_mac, dst_mac, src_ip, dst_ip, segment) do
    payload = Map.get(segment, :payload, <<>>)
    options = build_tcp_options(Map.get(segment, :options, %{}))
    offset = 5 + div(byte_size(options), 4)
    flags = segment.flags

    header_front =
      <<segment.src_port::16, segment.dst_port::16, segment.seq::32, segment.ack::32, offset::4, 0::6, 0::1,
        flag(flags, :ack)::1, flag(flags, :psh)::1, flag(flags, :rst)::1, flag(flags, :syn)::1, flag(flags, :fin)::1,
        segment.window::16>>

    length = byte_size(header_front) + 4 + byte_size(options) + byte_size(payload)
    pseudo = <<src_ip::binary, dst_ip::binary, 0, 6, length::16>>

    sum =
      pseudo
      |> sum_words(0)
      |> then(&sum_words(header_front, &1))
      |> then(&sum_words(options, &1))
      |> then(&sum_words(payload, &1))
      |> finish_checksum()

    [
      ethernet_ipv4(src_mac, dst_mac, src_ip, dst_ip, 6, length),
      header_front,
      <<sum::16, 0::16>>,
      options,
      payload
    ]
  end

  defp flag(flags, flag), do: if(flag in flags, do: 1, else: 0)

  defp build_tcp_options(options) do
    mss = if mss = options[:mss], do: <<2, 4, mss::16>>, else: <<>>
    wscale = if shift = options[:wscale], do: <<1, 3, 3, shift>>, else: <<>>
    mss <> wscale
  end

  @doc "Builds an Ethernet frame carrying a UDP datagram."
  @spec udp_frame(mac(), mac(), ip(), ip(), 0..65_535, 0..65_535, binary()) :: iodata()
  def udp_frame(src_mac, dst_mac, src_ip, dst_ip, src_port, dst_port, payload) do
    length = 8 + byte_size(payload)
    # A zero UDP checksum means "not computed", which IPv4 allows.
    [
      ethernet_ipv4(src_mac, dst_mac, src_ip, dst_ip, 17, length),
      <<src_port::16, dst_port::16, length::16, 0::16>>,
      payload
    ]
  end

  @doc """
  Builds the frames carrying a UDP datagram to a link of `mtu`: one
  frame, or IPv4 fragments of the datagram when it does not fit in one.
  """
  @spec udp_frames(mac(), mac(), ip(), ip(), 0..65_535, 0..65_535, binary(), pos_integer()) :: [iodata()]
  def udp_frames(src_mac, dst_mac, src_ip, dst_ip, src_port, dst_port, payload, mtu) do
    length = 8 + byte_size(payload)

    if 20 + length <= mtu do
      [udp_frame(src_mac, dst_mac, src_ip, dst_ip, src_port, dst_port, payload)]
    else
      datagram = <<src_port::16, dst_port::16, length::16, 0::16, payload::binary>>
      id = :erlang.unique_integer([:positive]) |> rem(65_536)
      # Every fragment but the last carries a multiple of 8 bytes.
      size = div(mtu - 20, 8) * 8

      fragment = fn chunk, offset, more ->
        front = ipv4_front(byte_size(chunk), id, more, offset)
        [ipv4_header(src_mac, dst_mac, src_ip, dst_ip, front), chunk]
      end

      fragments(datagram, 0, size, fragment)
    end
  end

  defp fragments(data, offset, size, fragment) when byte_size(data) > size do
    <<chunk::binary-size(^size), rest::binary>> = data
    [fragment.(chunk, offset, 1) | fragments(rest, offset + size, size, fragment)]
  end

  defp fragments(data, offset, _size, fragment), do: [fragment.(data, offset, 0)]

  @doc "Builds an Ethernet frame carrying an ICMP echo reply for `echo`."
  @spec icmp_echo_reply_frame(mac(), mac(), ip(), ip(), binary()) :: iodata()
  def icmp_echo_reply_frame(src_mac, dst_mac, src_ip, dst_ip, echo) do
    sum = checksum(<<0, 0, 0::16, echo::binary>>)
    [ethernet_ipv4(src_mac, dst_mac, src_ip, dst_ip, 1, 4 + byte_size(echo)), <<0, 0, sum::16>>, echo]
  end

  defp ethernet_ipv4(src_mac, dst_mac, src_ip, dst_ip, proto, payload_length) do
    total = 20 + payload_length
    front = <<0x45, 0, total::16, 0::16, 0b010::3, 0::13, 64, proto>>
    ipv4_header(src_mac, dst_mac, src_ip, dst_ip, front)
  end

  # A UDP fragment: not "don't fragment", and its offset in 8-byte units.
  defp ipv4_front(payload_length, id, more, offset),
    do: <<0x45, 0, 20 + payload_length::16, id::16, 0::1, 0::1, more::1, div(offset, 8)::13, 64, 17>>

  defp ipv4_header(src_mac, dst_mac, src_ip, dst_ip, front) do
    sum = checksum(<<front::binary, 0::16, src_ip::binary, dst_ip::binary>>)
    <<dst_mac::binary, src_mac::binary, @ipv4::16, front::binary, sum::16, src_ip::binary, dst_ip::binary>>
  end

  @doc "The Internet checksum (RFC 1071) of `data`."
  @spec checksum(binary()) :: 0..65_535
  def checksum(data), do: data |> sum_words(0) |> finish_checksum()

  # Sums 32-bit words where it can: the ones' complement sum folds the
  # same whatever multiple of 16 bits it was accumulated in. Each chunk
  # passed in must be of even length, except the last one of a packet.
  defp sum_words(<<a::32, b::32, c::32, d::32, rest::binary>>, acc), do: sum_words(rest, acc + a + b + c + d)
  defp sum_words(<<a::16, rest::binary>>, acc), do: sum_words(rest, acc + a)
  defp sum_words(<<a>>, acc), do: acc + (a <<< 8)
  defp sum_words(<<>>, acc), do: acc

  defp finish_checksum(sum) when sum > 0xFFFF, do: finish_checksum((sum &&& 0xFFFF) + (sum >>> 16))
  defp finish_checksum(sum), do: bnot(sum) &&& 0xFFFF

  @doc "Formats a 4-byte address as a dotted quad."
  @spec format_ip(ip()) :: String.t()
  def format_ip(<<a, b, c, d>>), do: "#{a}.#{b}.#{c}.#{d}"
end
