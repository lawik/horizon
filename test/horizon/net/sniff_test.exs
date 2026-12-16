defmodule Horizon.Net.SniffTest do
  use ExUnit.Case, async: true

  alias Horizon.Net.Sniff

  # A real ClientHello, as Erlang's own TLS client sends it.
  defp client_hello(options) do
    {:ok, listener} = :gen_tcp.listen(0, [:binary, active: false, ip: {127, 0, 0, 1}])
    {:ok, port} = :inet.port(listener)

    spawn(fn -> :ssl.connect({127, 0, 0, 1}, port, [verify: :verify_none] ++ options, 1_000) end)

    {:ok, socket} = :gen_tcp.accept(listener, 1_000)
    {:ok, hello} = :gen_tcp.recv(socket, 0, 1_000)
    hello
  end

  test "TLS: the server name and ALPN protocols come out of the ClientHello" do
    hello =
      client_hello(server_name_indication: ~c"Api.Example.com", alpn_advertised_protocols: ["h2", "http/1.1"])

    assert Sniff.classify(hello) == {:tls, %{host: "api.example.com", alpn: ["h2", "http/1.1"]}}
  end

  test "TLS without a server name is still TLS" do
    assert {:tls, %{host: nil}} = Sniff.classify(client_hello(server_name_indication: :disable))
  end

  test "an incomplete ClientHello asks for more" do
    hello = client_hello(server_name_indication: ~c"example.com")
    assert Sniff.classify(binary_part(hello, 0, 100)) == :more
  end

  test "HTTP: the host header, without its port" do
    request = "GET /path HTTP/1.1\r\nUser-Agent: x\r\nHost: Example.com:8080\r\n\r\n"
    assert Sniff.classify(request) == {:http, %{host: "example.com"}}
    assert Sniff.classify("POST /upload HTTP/1.1\r\nHost: a") == :more
    assert Sniff.classify("GE") == :more
  end

  test "anything else is unknown" do
    assert Sniff.classify(<<0, 1, 2, 3>>) == :unknown
    assert Sniff.classify("GETAWAY from here, this is not HTTP") == :unknown
  end

  test "an SSH client is known by its banner, even before all of it has arrived" do
    assert Sniff.classify("SSH-2.0-OpenSSH_9.6\r\n") == {:ssh, %{host: nil}}
    assert Sniff.classify("SSH") == :more
    assert Sniff.classify("SSH-2") == {:ssh, %{host: nil}}
  end
end
