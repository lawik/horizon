defmodule Horizon.Net.Sniff do
  @moduledoc """
  Classifies a guest connection from the first bytes it sends.

  This is what lets routing be transparent: nothing in the guest is told
  about a proxy, so the destination host has to come out of the traffic
  itself, from the TLS ClientHello's server name or an HTTP `Host`
  header. SSH is recognised by the banner its client sends first; it
  names no host, so an SSH connection is attributed by DNS.
  """

  @type result ::
          {:tls, %{host: String.t() | nil, alpn: [String.t()]}}
          | {:http, %{host: String.t() | nil}}
          | {:ssh, %{host: nil}}
          | :unknown
          | :more

  @max_tls_record 16_384 + 2048
  @max_http_head 16_384
  @http_method ~r/\A(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|CONNECT|TRACE) /
  @host_name ~r/\A[a-z0-9_-]+(?:\.[a-z0-9_-]+)*\z/
  @max_host_name 253

  @doc """
  Classifies `data`, the bytes received so far.

  Returns `:more` while the answer depends on bytes that have not
  arrived yet, and `:unknown` for anything that is neither TLS nor
  HTTP/1.
  """
  @spec classify(binary()) :: result()
  def classify(<<22, 3, _minor, length::16, rest::binary>>) when length <= @max_tls_record do
    if byte_size(rest) >= length do
      {:tls, client_hello(binary_part(rest, 0, length))}
    else
      :more
    end
  end

  def classify(<<22, 3, _rest::binary>>), do: :unknown
  def classify(<<"SSH-", _rest::binary>>), do: {:ssh, %{host: nil}}
  def classify(data) when byte_size(data) < 8, do: if(printable_prefix?(data), do: :more, else: :unknown)

  def classify(data) do
    cond do
      not Regex.match?(@http_method, data) -> :unknown
      String.contains?(data, "\r\n\r\n") -> {:http, %{host: http_host(data)}}
      byte_size(data) > @max_http_head -> {:http, %{host: nil}}
      true -> :more
    end
  end

  @doc """
  A name a guest gave for the host it wants, as policy is asked about it
  and as it is connected to: in lower case, without the dot a fully
  qualified name may end in. Nil for anything that is not a host name or
  an IPv4 address.

  The name is the guest's to choose, and it ends up in the URL a request
  is relayed to. One like `127.0.0.1#.example.com` would match a rule for
  `*.example.com` and then be requested from `127.0.0.1`, so nothing but
  the characters of a host name is let through.
  """
  @spec host_name(binary()) :: String.t() | nil
  def host_name(name) when byte_size(name) <= @max_host_name + 1 do
    name = name |> String.downcase(:ascii) |> String.replace_suffix(".", "")
    if byte_size(name) <= @max_host_name and Regex.match?(@host_name, name), do: name
  end

  def host_name(_too_long), do: nil

  defp printable_prefix?(data),
    do: data == <<>> or String.match?(data, ~r/\A[A-Z]+ ?\z/) or String.starts_with?("SSH-", data)

  defp http_host(data) do
    case Regex.run(~r/\r\nhost:[ \t]*([^\r\n]+?)[ \t]*\r\n/i, data) do
      [_all, host] -> host |> String.split(":") |> hd() |> host_name()
      nil -> nil
    end
  end

  # A ClientHello that does not parse (or is split over several records)
  # is still TLS; it just has no name to route on.
  defp client_hello(
         <<1, _length::24, _version::16, _random::binary-32, sid_size, _sid::binary-size(sid_size), cs_size::16,
           _cs::binary-size(cs_size), cm_size, _cm::binary-size(cm_size), ext_size::16,
           extensions::binary-size(ext_size), _::binary>>
       ) do
    extensions(extensions, %{host: nil, alpn: []})
  end

  defp client_hello(_other), do: %{host: nil, alpn: []}

  defp extensions(<<0::16, size::16, body::binary-size(size), rest::binary>>, acc) do
    host =
      case body do
        <<_list::16, 0, name_size::16, name::binary-size(name_size), _::binary>> -> host_name(name)
        _other -> nil
      end

    extensions(rest, %{acc | host: host})
  end

  defp extensions(<<16::16, size::16, body::binary-size(size), rest::binary>>, acc) do
    protocols =
      case body do
        <<list_size::16, list::binary-size(list_size)>> -> for <<n, name::binary-size(n) <- list>>, do: name
        _other -> []
      end

    extensions(rest, %{acc | alpn: protocols})
  end

  defp extensions(<<_type::16, size::16, _body::binary-size(size), rest::binary>>, acc), do: extensions(rest, acc)
  defp extensions(_done, acc), do: acc
end
