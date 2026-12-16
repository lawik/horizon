defmodule Horizon.Net.Dns do
  @moduledoc """
  The resolver guests are pointed at.

  Queries are relayed to the host's own resolvers, with three changes:
  names the policy denies get NXDOMAIN, AAAA queries get an empty answer
  (the link carries no IPv6, and a client offered an address it cannot
  reach wastes time finding that out), and every address handed out is
  remembered against the name that was asked for. That memory is what
  lets a connection with no TLS server name or `Host` header, such as
  SSH, still be attributed to a hostname.
  """

  @table __MODULE__
  @timeout 3_000
  @names_kept 16

  @doc "Creates the table of names handed out. Called once at boot."
  @spec init() :: :ok
  def init() do
    :ets.new(@table, [:named_table, :public, :set, read_concurrency: true])
    :ok
  end

  @doc "The name `session` last resolved to `ip`, if any."
  @spec name_for(String.t() | nil, <<_::32>>) :: String.t() | nil
  def name_for(session, ip) do
    case names_for(session, ip) do
      [name | _] -> name
      [] -> nil
    end
  end

  @doc """
  Every name `session` has recently resolved to `ip`, latest first. Many
  names share an address (CDNs, a provider's own services), so which one
  a connection to it is for is only known from the connection itself.
  """
  @spec names_for(String.t() | nil, <<_::32>>) :: [String.t()]
  def names_for(session, ip) do
    case :ets.lookup(@table, {session, ip}) do
      [{_key, names}] when is_list(names) -> names
      [{_key, name}] when is_binary(name) -> [name]
      [] -> []
    end
  end

  @doc "Forgets every name handed to `session`."
  @spec forget(String.t()) :: :ok
  def forget(session) do
    :ets.match_delete(@table, {{session, :_}, :_})
    :ok
  end

  @doc "Answers one DNS query packet from a guest."
  @spec answer(String.t() | nil, binary()) :: {:ok, binary()} | :error
  def answer(session, query) do
    with {:ok, message} <- :inet_dns.decode(query),
         [question | _rest] <- :inet_dns.msg(message, :qdlist) do
      name = question |> :inet_dns.dns_query(:domain) |> to_string() |> String.downcase()
      type = :inet_dns.dns_query(question, :type)

      cond do
        Horizon.hooks().decide(session, :dns, name, 53) == :deny ->
          Horizon.Activity.record(session, :dns, :deny, "lookup of #{name}", %{host: name})
          {:ok, synthesize(message, 3)}

        type == :aaaa ->
          {:ok, synthesize(message, 0)}

        address = local_address(session, name) ->
          {:ok, answer_with(session, name, message, address)}

        true ->
          relay(session, name, query)
      end
    else
      _undecodable -> :error
    end
  end

  # A name the embedding application answers itself
  # (`c:Horizon.Hooks.resolve/2`), say a forge reached only through the
  # host, which the guest is to reach through the data plane.
  defp local_address(session, name) do
    hooks = Horizon.hooks()

    if function_exported?(hooks, :resolve, 2) do
      case hooks.resolve(session, name) do
        {:ok, {_, _, _, _} = address} -> address
        :default -> nil
      end
    end
  end

  defp answer_with(session, name, message, {a, b, c, d} = address) do
    header = :inet_dns.make_header(:inet_dns.msg(message, :header), qr: true, ra: true, aa: true, rcode: 0)
    [question | _] = :inet_dns.msg(message, :qdlist)

    answers =
      if :inet_dns.dns_query(question, :type) == :a,
        do: [:inet_dns.make_rr(domain: String.to_charlist(name), type: :a, class: :in, ttl: 60, data: address)],
        else: []

    remember_name(session, name, <<a, b, c, d>>)

    [header: header, qdlist: :inet_dns.msg(message, :qdlist), anlist: answers, nslist: [], arlist: []]
    |> :inet_dns.make_msg()
    |> :inet_dns.encode()
  end

  defp synthesize(message, rcode) do
    header = :inet_dns.make_header(:inet_dns.msg(message, :header), qr: true, ra: true, rcode: rcode)

    [header: header, qdlist: :inet_dns.msg(message, :qdlist), anlist: [], nslist: [], arlist: []]
    |> :inet_dns.make_msg()
    |> :inet_dns.encode()
  end

  defp relay(session, name, query) do
    Enum.find_value(upstreams(), :error, fn server ->
      case exchange(server, query) do
        {:ok, reply} ->
          remember(session, name, reply)
          {:ok, reply}

        {:error, _reason} ->
          nil
      end
    end)
  end

  defp exchange(server, query) do
    family = if tuple_size(server) == 8, do: :inet6, else: :inet

    with {:ok, socket} <- :gen_udp.open(0, [:binary, family, active: false]) do
      result =
        with :ok <- :gen_udp.send(socket, server, 53, query),
             {:ok, {_address, _port, reply}} <- :gen_udp.recv(socket, 0, @timeout) do
          {:ok, reply}
        end

      :gen_udp.close(socket)
      result
    end
  end

  @doc false
  @spec remember_reply(String.t() | nil, String.t(), binary()) :: :ok
  def remember_reply(session, name, reply), do: remember(session, name, reply)

  @doc """
  Remembers that `session` reached `name` at `ip` (4 bytes), as if it had
  resolved it here: for a name learned from the connection itself, such
  as its TLS server name, when the lookup was answered before this
  process knew of it (the guest cached it across a restart).
  """
  @spec remember_name(term(), String.t(), binary()) :: true
  def remember_name(session, name, ip) do
    names = [name | List.delete(names_for(session, ip), name)] |> Enum.take(@names_kept)
    :ets.insert(@table, {{session, ip}, names})
  end

  defp remember(session, name, reply) do
    with {:ok, message} <- :inet_dns.decode(reply) do
      for record <- :inet_dns.msg(message, :anlist),
          :inet_dns.rr(record, :type) == :a,
          {a, b, c, d} <- [:inet_dns.rr(record, :data)] do
        remember_name(session, name, <<a, b, c, d>>)
      end
    end

    :ok
  end

  @doc "The resolvers queries are relayed to: configured, else the host's own."
  @spec upstreams() :: [:inet.ip_address()]
  def upstreams() do
    case Application.get_env(:horizon, :dns_upstreams) do
      [_first | _rest] = configured -> configured
      _unset -> system_resolvers()
    end
  end

  defp system_resolvers() do
    servers =
      case File.read("/etc/resolv.conf") do
        {:ok, contents} ->
          for line <- String.split(contents, "\n"),
              ["nameserver", address | _rest] <- [String.split(line)],
              {:ok, ip} <- [:inet.parse_address(String.to_charlist(address))],
              do: ip

        {:error, _unreadable} ->
          []
      end

    if servers == [], do: [{1, 1, 1, 1}], else: servers
  end
end
