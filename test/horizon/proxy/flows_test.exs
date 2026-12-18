defmodule Horizon.Proxy.FlowsTest do
  use ExUnit.Case, async: true

  alias Horizon.Proxy.Flows

  test "a flow is forgotten when its connection ends" do
    conn = spawn(fn -> Process.sleep(:infinity) end)
    :ok = Flows.register_port(61_001, %{conn: conn, session: "one"})
    assert %{session: "one"} = Flows.lookup(61_001)

    Process.exit(conn, :kill)
    _synced = :sys.get_state(Flows)
    assert Flows.lookup(61_001) == nil
  end

  test "a port given to a newer connection keeps that connection's flow when the older one ends" do
    older = spawn(fn -> Process.sleep(:infinity) end)
    :ok = Flows.register_port(61_002, %{conn: older, session: "older"})
    :ok = Flows.register_port(61_002, %{conn: self(), session: "newer"})

    Process.exit(older, :kill)
    _synced = :sys.get_state(Flows)
    assert %{session: "newer"} = Flows.lookup(61_002)
  end
end
