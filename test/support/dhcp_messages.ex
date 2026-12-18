defmodule Horizon.DhcpMessages do
  @moduledoc """
  DHCP messages as a guest's client sends them, and its replies taken
  apart, for the tests that play one.
  """

  @mac <<0x52, 0x54, 0, 1, 2, 3>>

  def message(type, opts \\ []) do
    ciaddr = Keyword.get(opts, :ciaddr, <<0::32>>)
    flags = if Keyword.get(opts, :broadcast, false), do: 0x8000, else: 0

    extra =
      for {code, value} <- Keyword.get(opts, :options, []), into: <<>>, do: <<code, byte_size(value), value::binary>>

    <<1, 1, 6, 0, 0xDEADBEEF::32, 0::16, flags::16, ciaddr::binary, 0::32, 0::32, 0::32, @mac::binary, 0::80,
      0::size(64 * 8), 0::size(128 * 8), 99, 130, 83, 99, 53, 1, type, extra::binary, 255>>
  end

  def parse(
        <<2, 1, 6, 0, xid::32, _secs::16, _flags::16, ciaddr::binary-4, yiaddr::binary-4, siaddr::binary-4,
          _giaddr::binary-4, chaddr::binary-16, _::binary-192, 99, 130, 83, 99, options::binary>>
      ) do
    %{xid: xid, ciaddr: ciaddr, yiaddr: yiaddr, siaddr: siaddr, chaddr: chaddr, options: options(options, %{})}
  end

  defp options(<<255, _::binary>>, acc), do: acc
  defp options(<<code, len, value::binary-size(len), rest::binary>>, acc), do: options(rest, Map.put(acc, code, value))
end
