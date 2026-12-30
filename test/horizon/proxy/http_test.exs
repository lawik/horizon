defmodule Horizon.Proxy.HttpTest do
  @moduledoc """
  The intercepting listeners, reached the way the network stack reaches
  them: a loopback connection registered as a guest flow.
  """
  use ExUnit.Case, async: false

  alias Horizon.Proxy
  alias Horizon.Proxy.Capture
  alias Horizon.Proxy.Flows
  alias Horizon.TestHooks

  defmodule Digest do
    @moduledoc false
    import Plug.Conn

    def digest(conn, size, hash) do
      case read_body(conn, length: 100_000) do
        {:ok, data, conn} -> {conn, size + byte_size(data), :crypto.hash_update(hash, data)}
        {:more, data, conn} -> digest(conn, size + byte_size(data), :crypto.hash_update(hash, data))
      end
    end
  end

  defmodule Upstream do
    @moduledoc false
    @behaviour Plug
    import Plug.Conn
    import Horizon.Proxy.HttpTest.Digest

    @impl true
    def init(opts), do: opts

    @impl true
    def call(%{request_path: "/digest"} = conn, _opts) do
      {conn, size, hash} = digest(conn, 0, :crypto.hash_init(:sha256))
      send_resp(conn, 200, "#{size} #{Base.encode16(:crypto.hash_final(hash))}")
    end

    def call(conn, _opts) do
      {:ok, body, conn} = read_body(conn)
      seen = Enum.map_join(conn.req_headers, "\n", fn {name, value} -> "#{name}=#{value}" end)
      send_resp(conn, 201, "#{conn.method} #{conn.request_path}?#{conn.query_string}\n#{body}\n#{seen}")
    end
  end

  setup do
    TestHooks.reset()
    Capture.clear()
    # The upstream in these tests is on loopback.
    TestHooks.put_setting(:allow_private_networks, true)
    on_exit(&TestHooks.reset/0)

    upstream = start_supervised!({Bandit, plug: Upstream, ip: {127, 0, 0, 1}, port: 0, startup_log: false})
    {:ok, {_address, port}} = ThousandIsland.listener_info(upstream)
    %{port: port}
  end

  defp flow(kind, port),
    do: %{
      session: "test",
      kind: kind,
      host: "localhost",
      alpn: [],
      dst_ip: <<127, 0, 0, 1>>,
      dst_port: port,
      conn: self()
    }

  defp exchange(socket, transport, request) do
    :ok = transport.send(socket, request)
    receive_all(socket, transport, "")
  end

  defp receive_all(socket, transport, acc) do
    case transport.recv(socket, 0, 2_000) do
      {:ok, data} ->
        if String.ends_with?(acc <> data, "0\r\n\r\n"),
          do: acc <> data,
          else: receive_all(socket, transport, acc <> data)

      {:error, _closed} ->
        acc
    end
  end

  test "a registered flow is replayed upstream with header rules applied", %{port: port} do
    TestHooks.put_headers([{"localhost", "authorization", "Bearer real"}])
    {:ok, socket} = :gen_tcp.connect({127, 0, 0, 1}, Proxy.port(:http), [:binary, active: false])
    :ok = Flows.register(socket, flow(:http, port))

    request =
      "POST /v1/things?x=1 HTTP/1.1\r\nHost: ignored.example\r\nAuthorization: Bearer placeholder\r\nContent-Length: 5\r\n\r\nhello"

    response = exchange(socket, :gen_tcp, request)

    assert response =~ "HTTP/1.1 201"
    assert response =~ "POST /v1/things?x=1"
    assert response =~ "hello"
    assert response =~ "authorization=Bearer real"
    refute response =~ "placeholder"
  end

  test "a large request body is streamed through intact", %{port: port} do
    {:ok, socket} = :gen_tcp.connect({127, 0, 0, 1}, Proxy.port(:http), [:binary, active: false])
    :ok = Flows.register(socket, flow(:http, port))
    body = :crypto.strong_rand_bytes(6_000_000)

    head = "POST /digest HTTP/1.1\r\nHost: x\r\nContent-Length: #{byte_size(body)}\r\n\r\n"
    response = exchange(socket, :gen_tcp, [head, body])

    assert response =~ "6000000 #{Base.encode16(:crypto.hash(:sha256, body))}"
  end

  test "with capture on, the exchange is kept whole but for the header the policy set", %{port: port} do
    TestHooks.put_setting(:capture_traffic, true)
    TestHooks.put_headers([{"localhost", "authorization", "Bearer real"}])
    {:ok, socket} = :gen_tcp.connect({127, 0, 0, 1}, Proxy.port(:http), [:binary, active: false])
    :ok = Flows.register(socket, flow(:http, port))

    request =
      "POST /v1/things HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer placeholder\r\nContent-Length: 5\r\n\r\nhello"

    assert exchange(socket, :gen_tcp, request) =~ "HTTP/1.1 201"
    _synced = :sys.get_state(Capture)

    assert [%{id: id, session: "test", method: "POST", status: 201, state: :done}] = Capture.list("test")
    captured = Capture.get(id)
    assert captured.url == "http://localhost:#{port}/v1/things"
    assert captured.injected == ["authorization"]
    assert {"authorization", "(set by horizon, not kept)"} in captured.request_headers
    refute Enum.any?(captured.request_headers, fn {_name, value} -> value =~ "Bearer" end)
    assert captured.request_body == "hello"
    assert captured.response_body =~ "POST /v1/things"
    assert captured.response_size == byte_size(captured.response_body)
    # The upstream echoes the headers it got, the added one too.
    assert captured.response_body =~ "authorization=***********\n"
    refute captured.response_body =~ "real"
  end

  test "a captured body is cut off at the limit, its size still whole", %{port: port} do
    TestHooks.put_setting(:capture_traffic, true)
    TestHooks.put_setting(:capture_body_kb, 64)
    {:ok, socket} = :gen_tcp.connect({127, 0, 0, 1}, Proxy.port(:http), [:binary, active: false])
    :ok = Flows.register(socket, flow(:http, port))
    body = :crypto.strong_rand_bytes(3_000_000)

    head = "POST /digest HTTP/1.1\r\nHost: x\r\nContent-Length: #{byte_size(body)}\r\n\r\n"
    assert exchange(socket, :gen_tcp, [head, body]) =~ "3000000 "
    _synced = :sys.get_state(Capture)

    assert [%{id: id, request_size: 3_000_000}] = Capture.list("test")
    assert Capture.get(id).request_body == binary_part(body, 0, 65_536)
  end

  test "with capture off, nothing is kept", %{port: port} do
    {:ok, socket} = :gen_tcp.connect({127, 0, 0, 1}, Proxy.port(:http), [:binary, active: false])
    :ok = Flows.register(socket, flow(:http, port))
    assert exchange(socket, :gen_tcp, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n") =~ "HTTP/1.1 201"
    _synced = :sys.get_state(Capture)
    assert Capture.list() == []
  end

  test "an unregistered client is refused" do
    {:ok, socket} = :gen_tcp.connect({127, 0, 0, 1}, Proxy.port(:http), [:binary, active: false])
    assert exchange(socket, :gen_tcp, "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n") =~ "HTTP/1.1 403"
  end

  test "a name that is not a host name is refused, not made into a URL", %{port: port} do
    # Read as a URL, what follows the # is a fragment: the request would go
    # to loopback, past the check below, with the headers of the name's rule.
    TestHooks.put_setting(:allow_private_networks, false)
    TestHooks.put_headers([{"*.example.com", "authorization", "Bearer real"}])
    {:ok, socket} = :gen_tcp.connect({127, 0, 0, 1}, Proxy.port(:http), [:binary, active: false])
    :ok = Flows.register(socket, %{flow(:http, port) | host: "127.0.0.1:#{port}#.example.com"})

    response = exchange(socket, :gen_tcp, "GET / HTTP/1.1\r\nHost: ignored.example\r\n\r\n")
    assert response =~ "HTTP/1.1 400"
    refute response =~ "Bearer real"
  end

  test "an upstream's 100 Continue is not taken for its answer", %{port: port} do
    {:ok, socket} = :gen_tcp.connect({127, 0, 0, 1}, Proxy.port(:http), [:binary, active: false])
    :ok = Flows.register(socket, flow(:http, port))

    request =
      "POST /v1/things HTTP/1.1\r\nHost: localhost\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\nhello"

    response = exchange(socket, :gen_tcp, request)
    assert response =~ "HTTP/1.1 201"
    assert response =~ "POST /v1/things?\nhello\n"
  end

  test "the answer to a HEAD keeps the length the upstream gave", %{port: port} do
    {:ok, socket} = :gen_tcp.connect({127, 0, 0, 1}, Proxy.port(:http), [:binary, active: false])
    :ok = Flows.register(socket, flow(:http, port))

    get = exchange(socket, :gen_tcp, "GET /sized HTTP/1.1\r\nHost: localhost\r\n\r\n")
    [_head, chunked] = String.split(get, "\r\n\r\n", parts: 2)
    {size, _rest} = Integer.parse(chunked, 16)

    :ok = :gen_tcp.send(socket, "HEAD /sized HTTP/1.1\r\nHost: localhost\r\n\r\n")
    {:ok, head} = :gen_tcp.recv(socket, 0, 2_000)
    assert head =~ "HTTP/1.1 201"
    # The upstream echoes the method, one letter longer here.
    assert head =~ "content-length: #{size + 1}\r\n"
  end

  test "private addresses are refused unless allowed", %{port: port} do
    TestHooks.put_setting(:allow_private_networks, false)
    {:ok, socket} = :gen_tcp.connect({127, 0, 0, 1}, Proxy.port(:http), [:binary, active: false])
    :ok = Flows.register(socket, flow(:http, port))
    assert exchange(socket, :gen_tcp, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n") =~ "HTTP/1.1 403"
  end

  test "the service's own web UI and API are refused even when private networks are allowed", %{port: port} do
    # The upstream stands in for the web listener by being on its port.
    TestHooks.put_control_plane_port(port)
    assert Horizon.Net.control_plane?(<<127, 0, 0, 1>>, port)
    refute Horizon.Net.control_plane?(<<127, 0, 0, 1>>, port + 1)
    refute Horizon.Net.control_plane?(<<203, 0, 113, 5>>, port)

    {:ok, socket} = :gen_tcp.connect({127, 0, 0, 1}, Proxy.port(:http), [:binary, active: false])
    :ok = Flows.register(socket, flow(:http, port))
    assert exchange(socket, :gen_tcp, "GET /api/json/sessions HTTP/1.1\r\nHost: localhost\r\n\r\n") =~ "HTTP/1.1 403"

    route = Horizon.Proxy.Router.route(%{flow(:unknown, port) | host: nil})
    assert route == :reject
  end

  test "TLS is terminated with a certificate for the requested name, signed by the CA", %{port: port} do
    [{:Certificate, ca_der, _}] = :public_key.pem_decode(Proxy.CA.certificate_pem())

    options = [
      :binary,
      active: false,
      verify: :verify_peer,
      cacerts: [ca_der],
      server_name_indication: ~c"some.host.example",
      alpn_advertised_protocols: ["http/1.1"]
    ]

    {:ok, tcp} = :gen_tcp.connect({127, 0, 0, 1}, Proxy.port(:tls), [:binary, active: false])
    :ok = Flows.register(tcp, %{flow(:http, port) | kind: :http})
    {:ok, socket} = :ssl.connect(tcp, options, 2_000)

    # Verified against our CA for a name that exists nowhere else; the
    # flow says plain HTTP upstream, which is what the test server speaks.
    assert exchange(socket, :ssl, "GET /secure HTTP/1.1\r\nHost: some.host.example\r\n\r\n") =~ "GET /secure"
  end

  test "the policy may answer a request itself; nothing goes upstream", %{port: port} do
    test = self()

    TestHooks.put_requests(fn session, method, host, path ->
      send(test, {:checked, session, method, host, path})

      if String.contains?(path, "git-upload-pack"),
        do: {:respond, 200, [{"content-type", "application/x-git-upload-pack-advertisement"}], "0013ERR not here\n"},
        else: :allow
    end)

    {:ok, socket} = :gen_tcp.connect({127, 0, 0, 1}, Proxy.port(:http), [:binary, active: false])
    :ok = Flows.register(socket, flow(:http, port))
    request = "GET /o/r.git/info/refs?service=git-upload-pack HTTP/1.1\r\nHost: localhost\r\n\r\n"
    response = exchange(socket, :gen_tcp, request)

    assert response =~ "HTTP/1.1 200"
    assert response =~ "application/x-git-upload-pack-advertisement"
    assert response =~ "0013ERR not here"
    refute response =~ "GET /o/r.git"
    assert_received {:checked, "test", "GET", "localhost", "/o/r.git/info/refs?service=git-upload-pack"}

    {:ok, other} = :gen_tcp.connect({127, 0, 0, 1}, Proxy.port(:http), [:binary, active: false])
    :ok = Flows.register(other, flow(:http, port))
    assert exchange(other, :gen_tcp, "GET /plain HTTP/1.1\r\nHost: localhost\r\n\r\n") =~ "GET /plain"
  end

  test "a refusal closes the connection, so a body never sent cannot swallow the next request",
       %{port: port} do
    TestHooks.put_requests(fn _session, _method, _host, path ->
      if path == "/upload",
        do: {:respond, 403, [{"content-type", "text/plain"}], "not allowed\n"},
        else: :allow
    end)

    {:ok, socket} = :gen_tcp.connect({127, 0, 0, 1}, Proxy.port(:http), [:binary, active: false])
    :ok = Flows.register(socket, flow(:http, port))

    # Refused before its body, the client keeps it and goes on to the next request.
    :ok = :gen_tcp.send(socket, "POST /upload HTTP/1.1\r\nHost: localhost\r\ncontent-length: 1000\r\n\r\n")
    {:ok, refusal} = :gen_tcp.recv(socket, 0, 2_000)
    assert refusal =~ "HTTP/1.1 403"
    assert refusal =~ ~r/\r\nconnection: close\r\n/i

    _ = :gen_tcp.send(socket, "GET /next HTTP/1.1\r\nHost: localhost\r\n\r\n")
    assert {:error, :closed} = :gen_tcp.recv(socket, 0, 2_000)
  end

  test "the policy may sign a request last, seeing its whole URL", %{port: port} do
    test = self()

    TestHooks.put_signer(fn session, method, url, headers ->
      send(test, {:signing, session, method, url})
      [{"authorization", "SIGNED"} | List.keydelete(headers, "authorization", 0)]
    end)

    {:ok, socket} = :gen_tcp.connect({127, 0, 0, 1}, Proxy.port(:http), [:binary, active: false])
    :ok = Flows.register(socket, flow(:http, port))
    request = "GET /bucket/key?list-type=2 HTTP/1.1\r\nHost: localhost\r\nAuthorization: guest\r\n\r\n"
    response = exchange(socket, :gen_tcp, request)

    assert response =~ "authorization=SIGNED"
    refute response =~ "authorization=guest"
    assert_received {:signing, "test", "GET", url}
    assert url == "http://localhost:#{port}/bucket/key?list-type=2"
  end

  test "the policy may rewrite a request body, which is sent whole with its new length", %{port: port} do
    test = self()

    TestHooks.put_rewriter(fn session, method, host, path ->
      send(test, {:rewriting, session, method, host, path})
      if path == "/v1/messages?beta=true", do: &String.replace(&1, "MARK", "the rules, longer")
    end)

    {:ok, socket} = :gen_tcp.connect({127, 0, 0, 1}, Proxy.port(:http), [:binary, active: false])
    :ok = Flows.register(socket, flow(:http, port))
    body = String.duplicate("x", 300_000) <> "MARK"
    head = "POST /v1/messages?beta=true HTTP/1.1\r\nHost: localhost\r\nContent-Length: #{byte_size(body)}\r\n\r\n"
    response = exchange(socket, :gen_tcp, [head, body])

    assert response =~ "the rules, longer\n"
    refute response =~ "MARK"
    assert response =~ "content-length=#{byte_size(body) - 4 + 17}"
    assert_received {:rewriting, "test", "POST", "localhost", "/v1/messages?beta=true"}
  end

  test "a body sent in an encoding not decoded here streams through as it was", %{port: port} do
    TestHooks.put_rewriter(fn _session, _method, _host, _path -> fn _body -> "replaced" end end)

    {:ok, socket} = :gen_tcp.connect({127, 0, 0, 1}, Proxy.port(:http), [:binary, active: false])
    :ok = Flows.register(socket, flow(:http, port))
    head = "POST /v1/messages HTTP/1.1\r\nHost: localhost\r\nContent-Encoding: br\r\nContent-Length: 4\r\n\r\n"
    response = exchange(socket, :gen_tcp, [head, "MARK"])

    assert response =~ "POST /v1/messages?\nMARK\n"
    refute response =~ "replaced"
  end

  for {encoding, encode} <- [{"gzip", &:zlib.gzip/1}, {"zstd", &:zstd.compress/1}] do
    test "a #{encoding} body is decoded for the policy and sent on uncompressed", %{port: port} do
      TestHooks.put_rewriter(fn _session, _method, _host, _path -> &String.replace(&1, "MARK", "rules") end)

      {:ok, socket} = :gen_tcp.connect({127, 0, 0, 1}, Proxy.port(:http), [:binary, active: false])
      :ok = Flows.register(socket, flow(:http, port))
      body = IO.iodata_to_binary(unquote(encode).("before MARK after"))

      head =
        "POST /v1/responses HTTP/1.1\r\nHost: localhost\r\nContent-Encoding: #{unquote(encoding)}\r\n" <>
          "Content-Length: #{byte_size(body)}\r\n\r\n"

      response = exchange(socket, :gen_tcp, [head, body])

      assert response =~ "before rules after\n"
      assert response =~ "content-length=18"
      refute response =~ "content-encoding"
    end
  end

  test "a compressed body the policy leaves as it was is sent as it came", %{port: port} do
    TestHooks.put_rewriter(fn _session, _method, _host, _path -> & &1 end)

    {:ok, socket} = :gen_tcp.connect({127, 0, 0, 1}, Proxy.port(:http), [:binary, active: false])
    :ok = Flows.register(socket, flow(:http, port))
    body = :zlib.gzip("plain")

    head =
      "POST /v1/responses HTTP/1.1\r\nHost: localhost\r\nContent-Encoding: gzip\r\nContent-Length: #{byte_size(body)}\r\n\r\n"

    response = exchange(socket, :gen_tcp, [head, body])

    assert response =~ "content-encoding=gzip"
    assert response =~ "content-length=#{byte_size(body)}"
  end

  test "a body that does not decode is sent as it came", %{port: port} do
    TestHooks.put_rewriter(fn _session, _method, _host, _path -> fn _body -> "replaced" end end)

    {:ok, socket} = :gen_tcp.connect({127, 0, 0, 1}, Proxy.port(:http), [:binary, active: false])
    :ok = Flows.register(socket, flow(:http, port))
    head = "POST /v1/responses HTTP/1.1\r\nHost: localhost\r\nContent-Encoding: zstd\r\nContent-Length: 4\r\n\r\n"
    response = exchange(socket, :gen_tcp, [head, "MARK"])

    assert response =~ "MARK\n"
    refute response =~ "replaced"
  end

  test "the policy is told which agent sent a request, for its headers and checks", %{port: port} do
    test = self()

    TestHooks.put_requests(fn _session, _method, _host, path, origin ->
      send(test, {:checked, path, origin})
      :allow
    end)

    {:ok, socket} = :gen_tcp.connect({127, 0, 0, 1}, Proxy.port(:http), [:binary, active: false])
    :ok = Flows.register(socket, Map.put(flow(:http, port), :origin, "agent-16"))
    response = exchange(socket, :gen_tcp, "GET /who HTTP/1.1\r\nHost: localhost\r\n\r\n")

    assert response =~ "x-test-origin=agent-16"
    assert_received {:checked, "/who", "agent-16"}
  end

  test "the policy may answer a request from its body, relaying nothing", %{port: port} do
    TestHooks.put_answerer(fn _session, "POST", _host, "/oauth/token" ->
      fn body -> {:respond, 200, [{"content-type", "text/plain"}], "you sent " <> body} end
    end)

    {:ok, socket} = :gen_tcp.connect({127, 0, 0, 1}, Proxy.port(:http), [:binary, active: false])
    :ok = Flows.register(socket, flow(:http, port))
    head = "POST /oauth/token HTTP/1.1\r\nHost: localhost\r\nContent-Length: 13\r\n\r\n"
    response = exchange(socket, :gen_tcp, [head, "refresh=named"])

    assert response =~ "200 OK"
    assert response =~ "you sent refresh=named"
    refute response =~ "POST /oauth/token?"
  end

  test "the policy is told of each response, with the request's headers as the guest sent them",
       %{port: port} do
    test = self()
    TestHooks.put_headers([{"localhost", "authorization", "Bearer real"}])

    TestHooks.put_observer(fn session, host, request_headers, status, response_headers ->
      send(test, {:observed, session, host, request_headers, status, response_headers})
    end)

    {:ok, socket} = :gen_tcp.connect({127, 0, 0, 1}, Proxy.port(:http), [:binary, active: false])
    :ok = Flows.register(socket, flow(:http, port))

    request =
      "GET /seen HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer placeholder\r\nX-Session: s1\r\n\r\n"

    assert exchange(socket, :gen_tcp, request) =~ "HTTP/1.1 201"

    assert_received {:observed, "test", "localhost", request_headers, 201, response_headers}
    assert {"authorization", "Bearer placeholder"} in request_headers
    assert {"x-session", "s1"} in request_headers
    assert List.keymember?(response_headers, "content-length", 0)
  end

  test "an observer that fails leaves the response alone", %{port: port} do
    TestHooks.put_observer(fn _session, _host, _request, _status, _response -> raise "oops" end)
    {:ok, socket} = :gen_tcp.connect({127, 0, 0, 1}, Proxy.port(:http), [:binary, active: false])
    :ok = Flows.register(socket, flow(:http, port))

    ExUnit.CaptureLog.capture_log(fn ->
      assert exchange(socket, :gen_tcp, "GET /x HTTP/1.1\r\nHost: localhost\r\n\r\n") =~ "HTTP/1.1 201"
    end)
  end

  describe "sent again when the policy asks" do
    setup do
      test = self()
      TestHooks.put_headers([{"localhost", "authorization", "Bearer first"}])

      # Every answer is taken as a credential at its limit, and another put in.
      TestHooks.put_observer(fn _session, _host, _request, status, _response ->
        send(test, {:observed, status})
        TestHooks.put_headers([{"localhost", "authorization", "Bearer second"}])
        :retry
      end)

      on_exit(fn -> :persistent_term.erase({__MODULE__, :retry}) end)
      :ok
    end

    test "a body read whole goes again with the headers applied anew", %{port: port} do
      TestHooks.put_rewriter(fn _session, _method, _host, _path -> & &1 end)
      test = self()

      TestHooks.put_observer(fn _session, _host, _request, status, _response ->
        send(test, {:observed, status})

        case :persistent_term.get({__MODULE__, :retry}, 0) do
          0 ->
            :persistent_term.put({__MODULE__, :retry}, 1)
            TestHooks.put_headers([{"localhost", "authorization", "Bearer second"}])
            :retry

          _ ->
            :ok
        end
      end)

      {:ok, socket} = :gen_tcp.connect({127, 0, 0, 1}, Proxy.port(:http), [:binary, active: false])
      :ok = Flows.register(socket, flow(:http, port))
      head = "POST /v1/messages HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\n\r\n"
      response = exchange(socket, :gen_tcp, [head, "hello"])

      assert response =~ "HTTP/1.1 201"
      assert response =~ "hello\n"
      assert response =~ "authorization=Bearer second"
      refute response =~ "Bearer first"
      assert_received {:observed, 201}
      assert_received {:observed, 201}
      refute_received {:observed, _}
    end

    test "at most twice", %{port: port} do
      {:ok, socket} = :gen_tcp.connect({127, 0, 0, 1}, Proxy.port(:http), [:binary, active: false])
      :ok = Flows.register(socket, flow(:http, port))

      assert exchange(socket, :gen_tcp, "GET /x HTTP/1.1\r\nHost: localhost\r\n\r\n") =~ "HTTP/1.1 201"

      for _ <- 1..3, do: assert_received({:observed, 201})
      refute_received {:observed, _}
    end

    test "a streamed body is not", %{port: port} do
      {:ok, socket} = :gen_tcp.connect({127, 0, 0, 1}, Proxy.port(:http), [:binary, active: false])
      :ok = Flows.register(socket, flow(:http, port))
      head = "POST /v1/things HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\n\r\n"
      response = exchange(socket, :gen_tcp, [head, "hello"])

      assert response =~ "hello\n"
      assert response =~ "authorization=Bearer first"
      assert_received {:observed, 201}
      refute_received {:observed, _}
    end
  end
end
