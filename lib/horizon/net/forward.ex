defmodule Horizon.Net.Forward do
  @moduledoc """
  A loopback port on the host that leads to a TCP port in a guest.

  The guest has no address the host can route to, so the way in is the
  same userspace stack the guest's own traffic comes out through: each
  connection accepted here is opened towards the guest by the session's
  `Horizon.Net.Link`. This is how `gnd` reaches sshd.
  """

  use GenServer

  alias Horizon.Net.Link

  @spec start_link(keyword()) :: GenServer.on_start()
  def start_link(opts), do: GenServer.start_link(__MODULE__, opts)

  @doc "The loopback port being listened on."
  @spec port(GenServer.server()) :: :inet.port_number()
  def port(forward), do: GenServer.call(forward, :port)

  @impl true
  def init(opts) do
    link = Keyword.fetch!(opts, :link)
    guest_port = Keyword.fetch!(opts, :guest_port)
    port = Keyword.get(opts, :port, 0)

    options = [:binary, active: false, nodelay: true, exit_on_close: false, reuseaddr: true, ip: {127, 0, 0, 1}]

    case :gen_tcp.listen(port, options) do
      {:ok, listener} ->
        spawn_link(fn -> accept_loop(listener, link, guest_port) end)
        {:ok, port} = :inet.port(listener)
        {:ok, %{listener: listener, port: port}}

      {:error, reason} ->
        {:stop, reason}
    end
  end

  @impl true
  def handle_call(:port, _from, state), do: {:reply, state.port, state}

  defp accept_loop(listener, link, guest_port) do
    case :gen_tcp.accept(listener) do
      {:ok, socket} ->
        case Link.open(link, guest_port, socket) do
          :ok -> :ok
          {:error, _reason} -> :gen_tcp.close(socket)
        end

        accept_loop(listener, link, guest_port)

      {:error, _closed} ->
        :ok
    end
  end
end
