defmodule Horizon.Proxy.Http do
  @moduledoc """
  The intercepting HTTP proxy guests' web traffic ends up in.

  By the time a request gets here, TLS has been terminated with a
  certificate from `Horizon.Proxy.CA`, so it is plain HTTP: this plug
  looks up which guest connection it came from, lets the policy change
  it, and replays it to the real host over a fresh, properly verified
  TLS connection. Bodies are streamed in both directions, so server-sent
  events and large transfers pass through as they happen, except a
  request body the policy rewrites (`c:Horizon.Hooks.rewrite_body/4`),
  which is read in full first, and decoded first when sent with gzip or
  zstd (it is then sent on uncompressed). Such a request, or one with no
  body, can be sent again when the policy asks on seeing the answer
  (`c:Horizon.Hooks.observe_response/5`). With capture
  on, a copy of each exchange is kept by `Horizon.Proxy.Capture`.

  Not handled yet: WebSocket upgrades and anything else that takes over
  the connection. Hosts that need those can be set to `passthrough`.
  """

  @behaviour Plug

  import Plug.Conn

  alias Horizon.Activity
  alias Horizon.Net.Sniff
  alias Horizon.Proxy.Capture
  alias Horizon.Proxy.Flows

  require Logger

  @hop_by_hop ~w(connection keep-alive proxy-authenticate proxy-authorization proxy-connection te trailer transfer-encoding upgrade host)
  @bodyless_methods ~w(GET HEAD DELETE OPTIONS)
  @receive_timeout :timer.minutes(30)
  @retries 2

  @impl true
  def init(opts), do: opts

  @impl true
  def call(conn, _opts) do
    %{port: port} = get_peer_data(conn)

    case Flows.lookup(port) do
      nil -> refuse(conn, 403, "#{Horizon.label()}: this listener only serves guest connections\n")
      flow -> forward(conn, flow)
    end
  end

  # The name is the guest's, or one it had resolved: only a host name goes
  # on to the policy and into the URL (`Horizon.Net.Sniff.host_name/1`).
  defp forward(conn, flow) do
    named = flow.host || conn.host
    host = Sniff.host_name(named)

    cond do
      host == nil -> refuse_name(conn, flow, named)
      not reachable?(host, flow.dst_port) -> refuse_private(conn, flow, host)
      response = answered(conn, flow, host) -> respond_instead(conn, flow, host, response)
      answer = body_answer(conn, flow, host) -> answer_from_body(conn, flow, host, answer)
      true -> relay(conn, flow, host)
    end
  end

  # The policy may answer a request itself instead of letting it through
  # (`c:Horizon.Hooks.check_request/4`).
  defp answered(conn, flow, host) do
    hooks = Horizon.hooks()
    path = if conn.query_string == "", do: conn.request_path, else: conn.request_path <> "?" <> conn.query_string

    answer =
      cond do
        function_exported?(hooks, :check_request, 5) ->
          hooks.check_request(flow.session, conn.method, host, path, flow[:origin])

        function_exported?(hooks, :check_request, 4) ->
          hooks.check_request(flow.session, conn.method, host, path)

        true ->
          :allow
      end

    case answer do
      :allow -> nil
      {:respond, status, headers, body} -> {status, headers, body}
    end
  end

  # The policy may answer a request from its body (`c:Horizon.Hooks.answer_request/4`).
  defp body_answer(conn, flow, host) do
    hooks = Horizon.hooks()
    path = if conn.query_string == "", do: conn.request_path, else: conn.request_path <> "?" <> conn.query_string

    if function_exported?(hooks, :answer_request, 4) do
      case hooks.answer_request(flow.session, conn.method, host, path) do
        fun when is_function(fun, 1) -> fun
        nil -> nil
      end
    end
  end

  defp answer_from_body(conn, flow, host, answer) do
    case read_whole(conn, []) do
      {:ok, body, conn} ->
        {:respond, status, headers, response} = answer.(body)
        respond_instead(conn, flow, host, {status, headers, response})

      {:error, _reason, conn} ->
        refuse(conn, 400, "#{Horizon.label()}: could not read the request\n")
    end
  end

  defp respond_instead(conn, flow, host, {status, headers, body}) do
    Logger.info("#{Horizon.who(flow)}: #{conn.method} #{host}#{conn.request_path} answered by policy with #{status}")

    Activity.record(
      flow.session,
      :request,
      :deny,
      "#{conn.method} #{host}#{conn.request_path} refused by policy",
      Horizon.tag(%{method: conn.method, url: "#{host}#{conn.request_path}", host: host}, flow)
    )

    conn |> merge_resp_headers(headers) |> refuse(status, body)
  end

  defp refuse_name(conn, flow, named) do
    Logger.warning("#{Horizon.who(flow)}: refused #{conn.method} to #{inspect(named)}, not a host name")
    refuse(conn, 400, "#{Horizon.label()}: #{inspect(named)} is not a host name\n")
  end

  defp refuse_private(conn, flow, host) do
    Logger.warning("#{Horizon.who(flow)}: refused #{conn.method} to #{host}, a private address")

    Activity.record(
      flow.session,
      :request,
      403,
      "#{conn.method} #{host}#{conn.request_path} refused: private address",
      Horizon.tag(%{method: conn.method, url: "#{host}#{conn.request_path}", host: host}, flow)
    )

    refuse(conn, 403, "#{Horizon.label()}: #{host} is on a private network\n")
  end

  # An answer given in place of the upstream's closes the connection
  # after it: most come before the request body is read, and a failed
  # relay may have read only part of it. Kept open, Bandit reads on for
  # the body the request announced, and a client that stops sending it
  # once refused, as some do, has its next request on the connection
  # taken for that body: it gets no answer and the connection hangs.
  # Closed, the client sees as much and reconnects. HTTP/2 has no such
  # header and refuses a stream, not the connection.
  defp refuse(conn, status, body) do
    conn =
      if get_http_protocol(conn) in [:"HTTP/1.1", :"HTTP/1.0"],
        do: put_resp_header(conn, "connection", "close"),
        else: conn

    send_resp(conn, status, body)
  end

  # The name comes from the guest, and the request is made from the
  # host: without this check `Host: localhost` would be a way into the
  # host's own services. The name is resolved again when connecting, so
  # a resolver that changes its answer in between can still get past.
  # The service's own web UI and API stay out of reach even when
  # private networks are allowed.
  defp reachable?(host, port) do
    case :inet.getaddr(String.to_charlist(host), :inet) do
      {:ok, address} ->
        not Horizon.Net.control_plane?(address, port) and
          (Horizon.hooks().setting(:allow_private_networks) or not Horizon.Net.private?(address))

      {:error, _unresolvable} ->
        true
    end
  end

  defp relay(conn, flow, host) do
    scheme = if flow.kind == :tls, do: "https", else: "http"
    {url, shown_url} = urls(conn, flow, scheme, host)
    {conn, rewritten, decoded?} = rewrite(conn, flow, host)

    headers = upstream_headers(conn, flow, host, url, rewritten, decoded?)

    capture =
      Capture.begin(flow.session, conn.method, shown_url, headers, Horizon.hooks().injected_headers(flow.session, host))

    if capture, do: start_capture()

    Process.put(:horizon_conn, conn)
    Process.put(:horizon_observe, {flow, host})
    if rewritten, do: tee(:horizon_capture_request, rewritten)
    body = rewritten || request_body(conn)
    result = send_upstream(conn, flow, {host, url}, {headers, body, decoded?}, @retries)
    Process.delete(:horizon_retry)
    conn = Process.delete(:horizon_conn)
    Process.delete(:horizon_observe)
    finish_capture(capture, result, Horizon.hooks().injected_values(flow.session, host))

    case result do
      {:ok, {:sent, status}} ->
        Logger.info("#{Horizon.who(flow)}: #{conn.method} #{url} -> #{status}")

        details = %{method: conn.method, url: "#{scheme}://#{host}#{conn.request_path}", host: host}

        Activity.record(
          flow.session,
          :request,
          status,
          "#{conn.method} #{scheme}://#{host}#{conn.request_path}",
          Horizon.tag(details, flow)
        )

        conn

      {:ok, {:pending, _status}} ->
        refuse(conn, 502, "#{Horizon.label()}: upstream sent no response\n")

      {:error, error, {:pending, _status}} ->
        Logger.warning("#{Horizon.who(flow)}: #{conn.method} #{url} failed: #{Exception.message(error)}")

        Activity.record(
          flow.session,
          :request,
          502,
          "#{conn.method} #{scheme}://#{host}#{conn.request_path} failed",
          Horizon.tag(%{method: conn.method, url: "#{scheme}://#{host}#{conn.request_path}", host: host}, flow)
        )

        refuse(conn, 502, "#{Horizon.label()}: #{Exception.message(error)}\n")

      {:error, _error, {:sent, _status}} ->
        conn
    end
  end

  # Sent again, at most `retries` more times, when the policy asks it on
  # seeing the answer begin (`c:Horizon.Hooks.observe_response/5`), with
  # its headers applied anew: only a request whose body is held whole
  # here, or that has none, since a streamed one is gone once sent.
  defp send_upstream(conn, flow, {host, url} = target, {headers, body, decoded?}, retries) do
    Process.put(:horizon_retry, retries > 0 and not match?({:stream, _}, body))
    request = Finch.build(conn.method, url, headers, body)

    case Finch.stream_while(request, Horizon.Finch, {:pending, nil}, &respond/2, receive_timeout: @receive_timeout) do
      {:ok, {:retry, status}} ->
        Logger.info("#{Horizon.who(flow)}: #{conn.method} #{url} -> #{status}, sent again as the policy asked")

        send_upstream(
          conn,
          flow,
          target,
          {upstream_headers(conn, flow, host, url, body, decoded?), body, decoded?},
          retries - 1
        )

      result ->
        result
    end
  end

  defp upstream_headers(conn, flow, host, url, body, decoded?) do
    conn.req_headers
    |> Enum.reject(fn {name, _value} -> name in dropped_headers(decoded?) end)
    |> apply_headers(flow, host)
    |> sized(if is_binary(body), do: body)
    |> sign(flow.session, conn.method, url)
  end

  defp apply_headers(headers, flow, host) do
    hooks = Horizon.hooks()

    if function_exported?(hooks, :apply_headers, 4),
      do: hooks.apply_headers(headers, flow.session, host, flow[:origin]),
      else: hooks.apply_headers(headers, flow.session, host)
  end

  # A body the policy rewrites is read whole, here, before anything is
  # sent upstream; any other is streamed (`request_body/1`). One sent
  # with gzip or zstd is decoded for the policy, and if the policy
  # changes it, sent on uncompressed (the third element says so); one
  # that does not decode, or is not changed, is sent as it came.
  defp rewrite(conn, flow, host) do
    hooks = Horizon.hooks()
    path = if conn.query_string == "", do: conn.request_path, else: conn.request_path <> "?" <> conn.query_string

    with true <- function_exported?(hooks, :rewrite_body, 4),
         {:ok, encoding} <- encoding(get_req_header(conn, "content-encoding")),
         fun when is_function(fun, 1) <- hooks.rewrite_body(flow.session, conn.method, host, path),
         {:ok, body, conn} <- read_whole(conn, []) do
      rewrite_decoded(conn, body, encoding, fun)
    else
      {:error, _reason, conn} -> {conn, "", false}
      _ -> {conn, nil, false}
    end
  end

  defp dropped_headers(true), do: ["content-encoding" | @hop_by_hop]
  defp dropped_headers(false), do: @hop_by_hop

  defp rewrite_decoded(conn, body, nil, fun), do: {conn, IO.iodata_to_binary(fun.(body)), false}

  defp rewrite_decoded(conn, body, encoding, fun) do
    with {:ok, plain} <- decode(encoding, body),
         rewritten when rewritten != plain <- IO.iodata_to_binary(fun.(plain)) do
      {conn, rewritten, true}
    else
      _ -> {conn, body, false}
    end
  end

  defp encoding([]), do: {:ok, nil}
  defp encoding(["identity"]), do: {:ok, nil}
  defp encoding([value]), do: value |> String.trim() |> String.downcase() |> known_encoding()
  defp encoding(_), do: :error

  defp known_encoding(value) when value in ["gzip", "x-gzip"], do: {:ok, :gzip}
  defp known_encoding("zstd"), do: {:ok, :zstd}
  defp known_encoding(_), do: :error

  defp decode(:gzip, body) do
    {:ok, :zlib.gunzip(body)}
  rescue
    _ -> :error
  end

  defp decode(:zstd, body) do
    {:ok, body |> :zstd.decompress() |> IO.iodata_to_binary()}
  rescue
    _ -> :error
  end

  defp read_whole(conn, acc) do
    case read_body(conn, length: 1_048_576, read_length: 262_144) do
      {:ok, data, conn} -> {:ok, IO.iodata_to_binary([acc, data]), conn}
      {:more, data, conn} -> read_whole(conn, [acc, data])
      {:error, reason} -> {:error, reason, conn}
    end
  end

  defp sized(headers, nil), do: headers

  defp sized(headers, body),
    do: [{"content-length", Integer.to_string(byte_size(body))} | List.keydelete(headers, "content-length", 0)]

  # Last say over the headers, with the whole URL to go by: where a
  # request has to be signed with a secret the guest does not hold
  # (`c:Horizon.Hooks.sign_request/4`).
  defp sign(headers, session, method, url) do
    hooks = Horizon.hooks()
    if function_exported?(hooks, :sign_request, 4), do: hooks.sign_request(session, method, url, headers), else: headers
  end

  # The URL to request, with the port always given, and the same as it
  # would be written, without a port that is the scheme's default.
  defp urls(conn, flow, scheme, host) do
    query = if conn.query_string == "", do: "", else: "?" <> conn.query_string
    default_port = if flow.kind == :tls, do: 443, else: 80
    port = if flow.dst_port == default_port, do: "", else: ":#{flow.dst_port}"

    {"#{scheme}://#{host}:#{flow.dst_port}#{conn.request_path}#{query}",
     "#{scheme}://#{host}#{port}#{conn.request_path}#{query}"}
  end

  defp request_body(conn) do
    has_body? =
      get_req_header(conn, "content-length") not in [[], ["0"]] or get_req_header(conn, "transfer-encoding") != []

    if conn.method in @bodyless_methods and not has_body? do
      nil
    else
      {:stream, Stream.resource(fn -> :more end, &read_chunk/1, fn _done -> :ok end)}
    end
  end

  # Finch consumes the request body in this process, so the connection
  # being read from can be threaded through the process dictionary.
  defp read_chunk(:done), do: {:halt, :done}

  defp read_chunk(:more) do
    case read_body(Process.get(:horizon_conn), length: 262_144, read_length: 262_144) do
      {:ok, data, conn} ->
        Process.put(:horizon_conn, conn)
        tee(:horizon_capture_request, data)
        {[data], :done}

      {:more, data, conn} ->
        Process.put(:horizon_conn, conn)
        tee(:horizon_capture_request, data)
        {[data], :more}

      {:error, _reason} ->
        {:halt, :done}
    end
  end

  defp respond({:status, status}, {:pending, _previous}), do: {:cont, {:pending, status}}

  # An interim response (100 Continue) is not the answer, which follows.
  # The guest's own `Expect` was answered by the listener it sent it to.
  defp respond({:headers, _headers}, {:pending, status}) when status in 100..199 and status != 101,
    do: {:cont, {:pending, nil}}

  defp respond({:headers, headers}, {:pending, status}) do
    conn = Process.get(:horizon_conn)

    if observe(conn, status, headers) == :retry and Process.get(:horizon_retry),
      do: {:halt, {:retry, status}},
      else: answer(conn, status, headers)
  end

  defp respond({:data, data}, {:sent, _status} = acc) do
    tee(:horizon_capture_response, data)
    conn = Process.get(:horizon_conn)

    if conn.state == :chunked do
      case chunk(conn, data) do
        {:ok, conn} ->
          Process.put(:horizon_conn, conn)
          {:cont, acc}

        {:error, _closed} ->
          {:halt, acc}
      end
    else
      {:cont, acc}
    end
  end

  defp respond(_other, acc), do: {:cont, acc}

  defp answer(conn, status, headers) do
    if Process.get(:horizon_capture_response), do: Process.put(:horizon_capture_headers, headers)
    # No body follows these, so the length the upstream gave is the only
    # one there is: of what a GET would have sent. Any other is chunked.
    bodyless? = conn.method == "HEAD" or status in [204, 304]

    headers =
      Enum.reject(headers, fn {name, _value} ->
        name in @hop_by_hop or (name == "content-length" and not bodyless?)
      end)

    conn = %{conn | resp_headers: headers}

    conn =
      if bodyless? do
        send_resp(conn, status, "")
      else
        send_chunked(conn, status)
      end

    Process.put(:horizon_conn, conn)
    {:cont, {:sent, status}}
  end

  # A hook that fails is logged, never the guest's response.
  defp observe(conn, status, headers) do
    hooks = Horizon.hooks()

    with {flow, host} <- Process.get(:horizon_observe),
         true <- function_exported?(hooks, :observe_response, 5) do
      try do
        hooks.observe_response(flow.session, host, conn.req_headers, status, headers)
      rescue
        error -> Logger.warning("#{Horizon.who(flow)}: observe_response failed: #{Exception.message(error)}")
      end
    end
  end

  # While an exchange is captured, its bodies are copied as they stream
  # past, up to the limit, into buffers in the process dictionary: the
  # same process reads the request and receives the response. Each
  # buffer is {kept, whole size, room left}.
  defp start_capture() do
    limit = Capture.body_limit()
    Process.put(:horizon_capture_request, {[], 0, limit})
    Process.put(:horizon_capture_response, {[], 0, limit})
  end

  defp tee(buffer, data) do
    case Process.get(buffer) do
      nil ->
        :ok

      {kept, size, room} ->
        take = min(byte_size(data), room)
        Process.put(buffer, {[kept, binary_part(data, 0, take)], size + byte_size(data), room - take})
    end
  end

  defp take_buffer(buffer, blanked) do
    {kept, size, _room} = Process.delete(buffer)
    {kept |> IO.iodata_to_binary() |> Capture.blank(blanked), size}
  end

  # `blanked` are the values the policy set, which a server may echo.
  defp finish_capture(nil, _result, _blanked), do: :ok

  defp finish_capture(id, result, blanked) do
    {request_body, request_size} = take_buffer(:horizon_capture_request, blanked)
    {response_body, response_size} = take_buffer(:horizon_capture_response, blanked)
    response_headers = Process.delete(:horizon_capture_headers) || []

    {status, error} =
      case result do
        {:ok, {:sent, status}} -> {status, nil}
        {:ok, {:pending, _status}} -> {502, "upstream sent no response"}
        {:error, error, {:pending, _status}} -> {502, Exception.message(error)}
        {:error, error, {:sent, status}} -> {status, "cut off: #{Exception.message(error)}"}
      end

    Capture.finish(id, %{
      status: status,
      error: error,
      request_body: request_body,
      request_size: request_size,
      response_headers: response_headers,
      response_body: response_body,
      response_size: response_size
    })
  end
end
