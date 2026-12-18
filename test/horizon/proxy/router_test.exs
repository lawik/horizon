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

  defp datagram(ip, port),
    do: %{
      session: "vm",
      kind: :udp,
      host: nil,
      dst_ip: ip,
      dst_port: port,
      guest_ip: <<10, 0, 2, 15>>,
      guest_port: 40_000,
      origin: nil
    }

  test "UDP is relayed only where the policy passes it through, never to private or multicast addresses" do
    assert Router.route_datagram(datagram(<<93, 184, 216, 34>>, 51_820)) == :drop

    TestHooks.put_defaults(%{udp: :passthrough, tls: :passthrough})
    assert Router.route_datagram(datagram(<<93, 184, 216, 34>>, 51_820)) == {:relay, {93, 184, 216, 34}, 51_820}

    for ip <- [<<192, 168, 1, 1>>, <<10, 0, 2, 2>>, <<127, 0, 0, 1>>, <<224, 0, 0, 251>>, <<255, 255, 255, 255>>],
        do: assert(Router.route_datagram(datagram(ip, 5353)) == :drop)
  end

  test "UDP to a name whose TLS is intercepted is dropped, so QUIC cannot go around interception" do
    TestHooks.put_defaults(%{udp: :passthrough, tls: :passthrough})
    TestHooks.put_rules([{"intercepted.example", :mitm}])
    Horizon.Net.Dns.remember_name("vm", "intercepted.example", <<93, 184, 216, 40>>)

    assert Router.route_datagram(datagram(<<93, 184, 216, 40>>, 443)) == :drop
    assert Router.route_datagram(datagram(<<93, 184, 216, 41>>, 443)) == {:relay, {93, 184, 216, 41}, 443}
  end

  test "a private address is refused however the policy words letting a connection through" do
    flow = %{syn(<<127, 0, 0, 1>>, 5432) | kind: :unknown}

    TestHooks.put_defaults(%{unknown: :passthrough})
    assert Router.route(flow) == :reject

    TestHooks.put_defaults(%{unknown: :allow})
    assert Router.route(flow) == :reject
    assert {:connect, {93, 184, 216, 34}, 5432, nil} = Router.route(%{flow | dst_ip: <<93, 184, 216, 34>>})
  end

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

  test "an interception rule on a connection that cannot be intercepted is still kept off private addresses" do
    TestHooks.put_defaults(%{unknown: :mitm})
    assert Router.route(%{syn(<<192, 168, 1, 1>>, 22) | kind: :unknown}) == :reject
  end

  test "SSH to a host with the git action goes to the git door; other kinds pass" do
    TestHooks.put_rules([{"github.com", :git}])
    ssh = %{syn(<<140, 82, 121, 4>>, 22) | kind: :ssh, host: "github.com"}
    assert {:connect, {127, 0, 0, 1}, port, _register} = Router.route(ssh)
    assert port == Horizon.Git.Ssh.port()
    assert {:connect, {140, 82, 121, 4}, 443, nil} = Router.route(%{ssh | kind: :unknown, dst_port: 443})
  end

  test "an address serving a name with a policy of its own is never connected first, whichever name was resolved last" do
    TestHooks.put_defaults(%{tls: :passthrough, http: :passthrough})
    TestHooks.put_rules([{"api.example.com", :mitm}])
    ip = <<203, 0, 113, 9>>

    # The guest resolved the intercepted name, then another on the same address.
    for name <- ["api.example.com", "www.example.com"], do: remember("vm", name, ip)
    assert Horizon.Net.Dns.names_for("vm", ip) == ["www.example.com", "api.example.com"]

    assert Router.preroute(syn(ip, 443)) == :sniff
    on_exit(fn -> Horizon.Net.Dns.forget("vm") end)
  end

  test "a connection passed through that turns out to be for an intercepted name is ended, not let through" do
    TestHooks.put_defaults(%{tls: :passthrough, http: :passthrough})
    TestHooks.put_rules([{"api.example.com", :mitm}])
    {:connect, _address, _port, observer} = Router.preroute(syn(<<203, 0, 113, 10>>, 443))
    assert observer.(%{syn(<<203, 0, 113, 10>>, 443) | kind: :tls, host: "api.example.com"}) == :reject
    assert observer.(%{syn(<<203, 0, 113, 10>>, 443) | kind: :tls, host: "other.example.com"}) == :ok
    on_exit(fn -> Horizon.Net.Dns.forget("vm") end)

    # The guest's lookup was answered before the data plane knew of it (it
    # cached the answer across a restart): its retry is not connected first
    # and ended again, but decided on its first bytes.
    assert Router.preroute(syn(<<203, 0, 113, 10>>, 443)) == :sniff
  end

  # What the resolver remembers from an answer for `name` resolving to `ip`.
  defp remember(session, name, <<a, b, c, d>>) do
    question = :inet_dns.make_dns_query(domain: String.to_charlist(name), type: :a, class: :in)
    answer = :inet_dns.make_rr(domain: String.to_charlist(name), type: :a, class: :in, ttl: 60, data: {a, b, c, d})
    header = :inet_dns.make_header(id: 1, qr: true, opcode: :query, rcode: 0)
    reply = :inet_dns.encode(:inet_dns.make_msg(header: header, qdlist: [question], anlist: [answer]))
    :ok = Horizon.Net.Dns.remember_reply(session, name, reply)
  end

  test "a name the policy answers itself resolves to its address and is remembered for it" do
    TestHooks.put_names(%{"gitlab.internal" => {198, 18, 0, 10}})
    on_exit(fn -> Horizon.Net.Dns.forget("vm") end)
    question = :inet_dns.make_dns_query(domain: ~c"gitlab.internal", type: :a, class: :in)
    query = :inet_dns.encode(:inet_dns.make_msg(header: :inet_dns.make_header(id: 7, rd: true), qdlist: [question]))

    assert {:ok, reply} = Horizon.Net.Dns.answer("vm", query)
    {:ok, message} = :inet_dns.decode(reply)
    assert [record] = :inet_dns.msg(message, :anlist)
    assert :inet_dns.rr(record, :data) == {198, 18, 0, 10}
    assert Horizon.Net.Dns.names_for("vm", <<198, 18, 0, 10>>) == ["gitlab.internal"]
  end
end
