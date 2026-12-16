defmodule Horizon.Proxy do
  @moduledoc """
  Supervises the intercepting listeners and everything they need.

  Two listeners on loopback, on ports the system picks: one terminates
  TLS with certificates from `Horizon.Proxy.CA`, the other takes
  plain HTTP. Both serve `Horizon.Proxy.Http`, and both only answer
  connections registered in `Horizon.Proxy.Flows`.
  """

  use Supervisor

  alias Horizon.Proxy.CA

  @spec start_link(keyword()) :: Supervisor.on_start()
  def start_link(opts), do: Supervisor.start_link(__MODULE__, opts, name: __MODULE__)

  @doc "The loopback port of the `:tls` or `:http` intercepting listener."
  @spec port(:tls | :http) :: :inet.port_number()
  def port(kind) do
    {_id, pid, _type, _modules} = List.keyfind(Supervisor.which_children(__MODULE__), kind, 0)
    {:ok, {_address, port}} = ThousandIsland.listener_info(pid)
    port
  end

  @impl true
  def init(opts) do
    cacerts = :public_key.cacerts_get()

    finch_pools = %{
      default: [size: 50, protocols: [:http1], conn_opts: [transport_opts: [cacerts: cacerts]]]
    }

    listener = [
      plug: Horizon.Proxy.Http,
      ip: {127, 0, 0, 1},
      port: 0,
      startup_log: false,
      http_options: [compress: false]
    ]

    children = [
      {CA, Keyword.take(opts, [:ca_dir])},
      Horizon.Proxy.Flows,
      Horizon.Proxy.Capture,
      {Finch, name: Horizon.Finch, pools: finch_pools},
      Supervisor.child_spec({Bandit, [scheme: :http] ++ listener}, id: :http),
      %{id: :tls, start: {__MODULE__, :start_tls_listener, [listener]}, type: :supervisor}
    ]

    Supervisor.init(children, strategy: :rest_for_one)
  end

  # The certificate options exist only once the CA has started, so they
  # are read when this child starts and not when the spec is built.
  @doc false
  @spec start_tls_listener(keyword()) :: Supervisor.on_start()
  def start_tls_listener(listener) do
    Bandit.start_link([scheme: :https, thousand_island_options: [transport_options: CA.server_options()]] ++ listener)
  end
end
