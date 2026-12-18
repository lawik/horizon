defmodule Horizon.Proxy.Flows do
  @moduledoc """
  Remembers which guest connection is behind each connection the
  network stack makes to the intercepting listeners.

  Those listeners are on loopback and see every client as 127.0.0.1, so
  the source port is the only thing that identifies a client. The stack
  registers the port here before it lets any of the guest's bytes
  through, and the proxy refuses a client it cannot find here. That is
  also what keeps other processes on the host from using the listeners
  as an open proxy.
  """

  use GenServer

  @table __MODULE__

  @type flow :: %{
          session: String.t() | nil,
          kind: :tls | :http | :unknown,
          host: String.t() | nil,
          dst_ip: <<_::32>>,
          dst_port: :inet.port_number(),
          conn: pid()
        }

  @spec start_link(keyword()) :: GenServer.on_start()
  def start_link(opts), do: GenServer.start_link(__MODULE__, opts, name: __MODULE__)

  @doc "Registers `flow` for the local port of `socket` until `flow.conn` exits."
  @spec register(port(), flow()) :: :ok
  def register(socket, flow) do
    {:ok, port} = :inet.port(socket)
    GenServer.call(__MODULE__, {:register, port, flow})
  end

  @doc "Registers `flow` for loopback port `port` until `flow.conn` exits."
  @spec register_port(:inet.port_number(), flow()) :: :ok
  def register_port(port, flow), do: GenServer.call(__MODULE__, {:register, port, flow})

  @doc "The flow that connected from loopback port `port`."
  @spec lookup(:inet.port_number()) :: flow() | nil
  def lookup(port) do
    case :ets.lookup(@table, port) do
      [{_port, flow}] -> flow
      [] -> nil
    end
  end

  @impl true
  def init(_opts) do
    :ets.new(@table, [:named_table, :protected, :set, read_concurrency: true])
    {:ok, %{}}
  end

  @impl true
  def handle_call({:register, port, flow}, _from, monitors) do
    :ets.insert(@table, {port, flow})
    {:reply, :ok, Map.put(monitors, Process.monitor(flow.conn), port)}
  end

  # The port may have been given to a newer connection by now, whose flow
  # is not this one's to forget.
  @impl true
  def handle_info({:DOWN, ref, :process, pid, _reason}, monitors) do
    {port, monitors} = Map.pop(monitors, ref)

    case :ets.lookup(@table, port) do
      [{_port, %{conn: ^pid}}] -> :ets.delete(@table, port)
      _replaced -> :ok
    end

    {:noreply, monitors}
  end
end
