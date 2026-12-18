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

  test "a name is taken as policy knows it: without the dot a full name may end in" do
    hello = client_hello(server_name_indication: ~c"api.example.com")
    dotted = String.replace(hello, "api.example.com", "pi.example.com.")

    assert {:tls, %{host: "pi.example.com"}} = Sniff.classify(dotted)
    assert Sniff.classify("GET / HTTP/1.1\r\nHost: Example.com.\r\n\r\n") == {:http, %{host: "example.com"}}
  end

  test "what is not a host name names no host, so it cannot be read two ways" do
    hello = client_hello(server_name_indication: ~c"api.example.com")

    assert {:tls, %{host: nil}} = Sniff.classify(String.replace(hello, "api.example.com", "evil.test#.a.com"))
    assert Sniff.classify("GET / HTTP/1.1\r\nHost: 127.0.0.1#\r\n\r\n") == {:http, %{host: nil}}
    assert Sniff.classify("GET / HTTP/1.1\r\nHost: evil.test/x?.example.com\r\n\r\n") == {:http, %{host: nil}}
    assert Sniff.classify("GET / HTTP/1.1\r\nHost: user@example.com\r\n\r\n") == {:http, %{host: nil}}

    assert Sniff.host_name("10.0.0.1") == "10.0.0.1"
    assert Sniff.host_name("under_score.example.com") == "under_score.example.com"
    assert Sniff.host_name("") == nil
    assert Sniff.host_name(".") == nil
    assert Sniff.host_name("a..b") == nil
    assert Sniff.host_name(String.duplicate("a", 254)) == nil
    assert Sniff.host_name(<<"caf", 0xC3, 0xA9, ".example">>) == nil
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
