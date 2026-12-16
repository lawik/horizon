defmodule Horizon.Proxy.RouterTest do
  use ExUnit.Case, async: false

  alias Horizon.Proxy.Router
  alias Horizon.TestHooks

  setup do
    TestHooks.reset()
    on_exit(&TestHooks.reset/0)
  end

  defp syn(ip, port),
    do: %{
      session: "vm",
      kind: :unknown,
      host: nil,
      alpn: [],
      dst_ip: ip,
      dst_port: port,
      guest_port: 40_000,
      conn: self()
    }

  test "connects first when every kind of connection would be passed through" do
    TestHooks.put_defaults(%{tls: :passthrough, http: :passthrough})
    assert {:connect, {93, 184, 216, 34}, 443, observer} = Router.preroute(syn(<<93, 184, 216, 34>>, 443))
    assert observer.(%{syn(<<93, 184, 216, 34>>, 443) | kind: :tls, host: "example.com"}) == :ok
  end

  test "sniffs when the answer depends on what the connection carries" do
    # The defaults intercept TLS and HTTP and pass everything else.
    assert Router.preroute(syn(<<93, 184, 216, 34>>, 443)) == :sniff
  end

  test "refuses on the SYN what every kind would be refused, private addresses included" do
    TestHooks.put_defaults(%{tls: :passthrough, http: :passthrough})
    assert Router.preroute(syn(<<192, 168, 1, 1>>, 22)) == :reject
    assert Router.preroute(syn(<<10, 0, 2, 2>>, 80)) == :reject
  end

  test "a name the connection gives for itself can still be refused" do
    TestHooks.put_defaults(%{tls: :passthrough, http: :passthrough})
    TestHooks.put_rules([{"evil.example", :deny}])
    {:connect, _address, _port, observer} = Router.preroute(syn(<<93, 184, 216, 34>>, 443))
    assert observer.(%{syn(<<93, 184, 216, 34>>, 443) | kind: :tls, host: "evil.example"}) == :reject
  end
end
