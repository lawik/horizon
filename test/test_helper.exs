Application.put_env(:horizon, :hooks, Horizon.TestHooks)
Horizon.TestHooks.reset()

ca_dir = Path.join(System.tmp_dir!(), "horizon-test-ca-#{System.unique_integer([:positive])}")
{:ok, horizon} = Horizon.start_link(ca_dir: ca_dir)
Process.unlink(horizon)
ExUnit.after_suite(fn _results -> File.rm_rf!(ca_dir) end)

ExUnit.start()
