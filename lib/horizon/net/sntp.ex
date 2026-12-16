defmodule Horizon.Net.Sntp do
  @moduledoc """
  Tells the guest the time, from the host's clock (SNTP, RFC 4330).

  The link drops UDP other than DNS, DHCP and this, so a guest's NTP
  client could otherwise never sync. Requests are answered whatever
  address they were sent to, so a guest configured with public pool
  servers is served as well as one that took the gateway from DHCP.

  The answer claims stratum 3: the host is presumed to keep its own
  clock in sync, and the guest is one step further away.
  """

  import Bitwise

  # Seconds from the NTP epoch (1900) to the Unix epoch (1970).
  @epoch_offset 2_208_988_800
  @client 3
  @server 4
  @stratum 3
  # 2^-20 s, about a microsecond.
  @precision -20

  @doc """
  Answers one SNTP request, at `now` (Unix time in nanoseconds), or
  `:ignore` for anything that is not a client request.
  """
  @spec answer(binary(), integer()) :: {:ok, binary()} | :ignore
  def answer(
        <<_li::2, version::3, @client::3, _stratum, poll, _rest::binary-37, transmit::binary-8, _ext::binary>>,
        now
      )
      when version in 1..4 do
    stamp = timestamp(now)

    {:ok,
     <<0::2, version::3, @server::3, @stratum, poll, @precision::signed-8, 0::32, 0::16, 0x0100::16, "LOCL",
       stamp::binary, transmit::binary, stamp::binary, stamp::binary>>}
  end

  def answer(_message, _now), do: :ignore

  @doc "`unix_ns` as a 64-bit NTP timestamp."
  @spec timestamp(integer()) :: <<_::64>>
  def timestamp(unix_ns) do
    seconds = div(unix_ns, 1_000_000_000) + @epoch_offset
    fraction = div(rem(unix_ns, 1_000_000_000) <<< 32, 1_000_000_000)
    <<seconds &&& 0xFFFFFFFF::32, fraction::32>>
  end
end
