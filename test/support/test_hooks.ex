defmodule Horizon.TestHooks do
  @moduledoc """
  A `Horizon.Hooks` for tests, set from the test process with `put/2`
  and back to its defaults with `reset/0`. Like a real one, it answers
  from `:persistent_term`.
  """

  @behaviour Horizon.Hooks

  alias Horizon.Rules

  @defaults %{
    rules: [],
    headers: [],
    defaults: %{tls: :mitm, http: :mitm, ssh: :passthrough, unknown: :passthrough, udp: :deny},
    settings: %{allow_private_networks: false, capture_traffic: false, capture_body_kb: 1024, capture_memory_mb: 256},
    control_plane_port: nil,
    git: nil,
    requests: nil,
    signer: nil,
    rewriter: nil,
    answerer: nil,
    names: %{},
    listener: nil,
    observer: nil
  }

  @doc "Back to the defaults: no rules, no headers, capture off, private networks denied."
  def reset(), do: :persistent_term.put(__MODULE__, @defaults)

  @doc "Host rules as `{pattern, action}`."
  def put_rules(rules), do: update(:rules, Rules.compile(rules))

  @doc "Header rules as `{pattern, header, value}`."
  def put_headers(headers),
    do: update(:headers, for({host, name, value} <- headers, do: {Rules.pattern(host), String.downcase(name), value}))

  @doc "The actions for connections no rule matches, by kind."
  def put_defaults(defaults), do: update(:defaults, Map.merge(state().defaults, defaults))

  def put_setting(key, value), do: update(:settings, Map.put(state().settings, key, value))
  def put_control_plane_port(port), do: update(:control_plane_port, port)

  @doc "Answers git_authorize/5 with `fun`, given (session, host, access, repo) and, if it takes five, the origin."
  def put_git(fun), do: update(:git, fun)

  @doc "Answers check_request/4 with `fun`, given (session, method, host, path)."
  def put_requests(fun), do: update(:requests, fun)

  @doc "Answers sign_request/4 with `fun`, given (session, method, url, headers)."
  def put_signer(fun), do: update(:signer, fun)

  @doc "Answers answer_request/4 with `fun`, given (session, method, host, path)."
  def put_answerer(fun), do: update(:answerer, fun)

  @doc "Answers rewrite_body/4 with `fun`, given (session, method, host, path)."
  def put_rewriter(fun), do: update(:rewriter, fun)

  @doc "Calls `fun` from observe_response/5, given (session, host, request headers, status, response headers)."
  def put_observer(fun), do: update(:observer, fun)

  @doc "Names resolve/2 answers itself, as `%{name => address}`."
  def put_names(names), do: update(:names, names)

  @doc "Sends every broadcast to `pid` as `{:broadcast, topic, message}`."
  def listen(pid), do: update(:listener, pid)

  defp update(key, value), do: :persistent_term.put(__MODULE__, Map.put(state(), key, value))
  defp state(), do: :persistent_term.get(__MODULE__, @defaults)

  @impl true
  def decide(_session, kind, host, _port) do
    case Rules.match(state().rules, host) do
      nil -> if kind == :dns, do: :allow, else: state().defaults[kind]
      :deny -> :deny
      _action when kind == :dns -> :allow
      action -> action
    end
  end

  @impl true
  def apply_headers(headers, _session, host) do
    for {pattern, name, value} <- state().headers, Regex.match?(pattern, host), reduce: headers do
      headers -> [{name, value} | List.keydelete(headers, name, 0)]
    end
  end

  # What sent a request is told to the upstream, so tests can see it arrived.
  @impl true
  def apply_headers(headers, session, host, nil), do: apply_headers(headers, session, host)

  def apply_headers(headers, session, host, origin),
    do: [{"x-test-origin", origin} | apply_headers(headers, session, host)]

  @impl true
  def injected_headers(_session, host),
    do: for({pattern, name, _value} <- state().headers, Regex.match?(pattern, host), uniq: true, do: name)

  @impl true
  def injected_values(_session, host),
    do: for({pattern, _name, value} <- state().headers, Regex.match?(pattern, host), uniq: true, do: value)

  @impl true
  def setting(key), do: Map.fetch!(state().settings, key)

  @impl true
  def control_plane?(address, port),
    do: port == state().control_plane_port and (match?({127, _, _, _}, address) or Horizon.Net.host_address?(address))

  @impl true
  def git_authorize(session, host, access, repo, origin) do
    case state().git do
      nil -> {:deny, "no git here"}
      fun when is_function(fun, 5) -> fun.(session, host, access, repo, origin)
      fun -> fun.(session, host, access, repo)
    end
  end

  @impl true
  def check_request(session, method, host, path), do: check_request(session, method, host, path, nil)

  @impl true
  def check_request(session, method, host, path, origin) do
    case state().requests do
      nil -> :allow
      fun when is_function(fun, 5) -> fun.(session, method, host, path, origin)
      fun -> fun.(session, method, host, path)
    end
  end

  @impl true
  def sign_request(session, method, url, headers) do
    case state().signer do
      nil -> headers
      fun -> fun.(session, method, url, headers)
    end
  end

  @impl true
  def resolve(_session, name) do
    case state().names do
      %{^name => address} -> {:ok, address}
      _ -> :default
    end
  end

  # Any address but the guest's own is named after its last byte.
  @impl true
  def answer_request(session, method, host, path) do
    case state().answerer do
      nil -> nil
      fun -> fun.(session, method, host, path)
    end
  end

  @impl true
  def rewrite_body(session, method, host, path) do
    case state().rewriter do
      nil -> nil
      fun -> fun.(session, method, host, path)
    end
  end

  @impl true
  def origin(_session, {10, 0, 2, 15}), do: nil
  def origin(_session, {_, _, _, last}), do: "agent-#{last}"

  @impl true
  def observe_response(session, host, request_headers, status, response_headers) do
    if fun = state().observer, do: fun.(session, host, request_headers, status, response_headers)
  end

  @impl true
  def broadcast(topic, message) do
    if pid = state().listener, do: send(pid, {:broadcast, topic, message})
    :ok
  end
end
