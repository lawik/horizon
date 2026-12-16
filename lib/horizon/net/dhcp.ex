defmodule Horizon.Net.Dhcp do
  @moduledoc """
  A DHCP server for a link with one guest on it (RFC 2131).

  There is one address to hand out, the guest's, so there is no pool and
  no lease table: every DISCOVER is offered the guest's address, every
  REQUEST for it is acknowledged, and a REQUEST for any other address
  (a lease remembered from another network) is refused with a NAK, which
  sends the client back to DISCOVER. The gateway is offered as router,
  resolver and time server, since `Horizon.Net.Link` answers for all three.

  This is what lets guests whose network configuration was written for
  DHCP elsewhere (cloud images configured on first boot, say) come up on
  a link with no change to their disks.
  """

  @type config :: %{
          guest_ip: <<_::32>>,
          gateway_ip: <<_::32>>,
          netmask: <<_::32>>,
          mtu: pos_integer(),
          lease_seconds: pos_integer()
        }

  @type reply :: %{dst_ip: <<_::32>>, broadcast?: boolean(), payload: binary()}

  @cookie <<99, 130, 83, 99>>

  @discover 1
  @offer 2
  @request 3
  @ack 5
  @nak 6
  @inform 8

  @doc """
  Answers one message from the guest's DHCP client (UDP to port 67), or
  `:ignore` for anything that wants no answer (RELEASE, DECLINE, replies,
  what does not parse).
  """
  @spec answer(binary(), config()) :: {:reply, reply()} | :ignore
  def answer(
        <<1, 1, 6, _hops, xid::binary-4, _secs::16, flags::binary-2, ciaddr::binary-4, _yiaddr::binary-4,
          _siaddr::binary-4, giaddr::binary-4, chaddr::binary-16, _sname::binary-64, _file::binary-128, @cookie,
          options::binary>>,
        config
      ) do
    options = parse_options(options, %{})
    request = %{xid: xid, flags: flags, ciaddr: ciaddr, giaddr: giaddr, chaddr: chaddr}

    case options do
      %{53 => <<@discover>>} -> {:reply, build(request, @offer, config)}
      %{53 => <<@request>>} -> {:reply, answer_request(request, options, config)}
      %{53 => <<@inform>>} -> {:reply, build(%{request | ciaddr: ciaddr}, @ack, config, inform: true)}
      _other -> :ignore
    end
  end

  def answer(_message, _config), do: :ignore

  # A REQUEST names the address it wants in option 50 while selecting or
  # rebooting, and in ciaddr while renewing or rebinding.
  defp answer_request(request, options, config) do
    wanted =
      case options do
        %{50 => <<_::binary-4>> = address} -> address
        _renewing -> request.ciaddr
      end

    if wanted == config.guest_ip,
      do: build(request, @ack, config),
      else: build(%{request | ciaddr: <<0::32>>}, @nak, config)
  end

  defp build(request, type, config, opts \\ []) do
    inform? = Keyword.get(opts, :inform, false)
    yiaddr = if type == @nak or inform?, do: <<0::32>>, else: config.guest_ip

    header =
      <<2, 1, 6, 0, request.xid::binary, 0::16, request.flags::binary, request.ciaddr::binary, yiaddr::binary,
        config.gateway_ip::binary, request.giaddr::binary, request.chaddr::binary, 0::size(64 * 8), 0::size(128 * 8),
        @cookie::binary>>

    payload = IO.iodata_to_binary([header, reply_options(type, config, inform?), 255])

    # A client with no address yet cannot take a unicast to the address
    # it is being offered unless it says so; broadcast is always safe.
    # A NAK is always broadcast (RFC 2131 4.3.2).
    if request.ciaddr != <<0::32>> and type != @nak,
      do: %{dst_ip: request.ciaddr, broadcast?: false, payload: payload},
      else: %{dst_ip: <<255, 255, 255, 255>>, broadcast?: true, payload: payload}
  end

  defp reply_options(@nak, config, _inform?), do: [option(53, <<@nak>>), option(54, config.gateway_ip)]

  defp reply_options(type, config, inform?) do
    lease =
      if inform? do
        []
      else
        seconds = config.lease_seconds

        [
          option(51, <<seconds::32>>),
          option(58, <<div(seconds, 2)::32>>),
          option(59, <<div(seconds * 7, 8)::32>>)
        ]
      end

    [
      option(53, <<type>>),
      option(54, config.gateway_ip),
      lease,
      option(1, config.netmask),
      option(3, config.gateway_ip),
      option(6, config.gateway_ip),
      option(42, config.gateway_ip),
      option(26, <<config.mtu::16>>)
    ]
  end

  defp option(code, value), do: <<code, byte_size(value), value::binary>>

  defp parse_options(<<255, _rest::binary>>, acc), do: acc
  defp parse_options(<<0, rest::binary>>, acc), do: parse_options(rest, acc)

  defp parse_options(<<code, length, value::binary-size(length), rest::binary>>, acc),
    do: parse_options(rest, Map.put_new(acc, code, value))

  defp parse_options(_truncated, acc), do: acc
end
