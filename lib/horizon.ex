defmodule Horizon do
  @moduledoc """
  A guest VM's whole network, in userspace, behind a proxy you control.

  The guest's only NIC is a unix socket (QEMU's `-netdev stream`) held by
  a `Horizon.Net.Link`. The link implements Ethernet, ARP, DHCP, IP, TCP,
  DNS and SNTP itself, terminates every TCP connection as whatever
  address the guest dialled, classifies it on its first bytes, and asks
  `Horizon.Proxy.Router` what to do with it: intercept (`:mitm`), connect
  it as it is (`:passthrough`) or reset it (`:deny`).

  The application embedding this library decides policy. It implements
  `Horizon.Hooks`, names the module in its config, and starts this
  supervisor:

      config :horizon, hooks: MyApp.NetHooks

      children = [{Horizon, ca_dir: "/var/lib/myapp/ca"}, ...]

  Each guest then gets a link of its own, started wherever the embedding
  application keeps per-guest processes:

      Horizon.Net.Link.start_link(
        socket_path: ".../net.sock",
        session: "vm-name",
        guest_mac: <<0x52, 0x54, 0, 1, 2, 3>>,
        router: &Horizon.Proxy.Router.route/1
      )

  ## Options

    * `:ca_dir` (required): where the interception CA's certificate and
      key live, created on first start, and the git door's SSH host key
      (`ssh/`). The keys never leave it.
  """

  use Supervisor

  alias Horizon.Net.Dns

  @spec start_link(keyword()) :: Supervisor.on_start()
  def start_link(opts), do: Supervisor.start_link(__MODULE__, opts, name: __MODULE__)

  @doc "The module implementing `Horizon.Hooks`."
  @spec hooks() :: module()
  def hooks(), do: Application.fetch_env!(:horizon, :hooks)

  @doc """
  How the proxy names itself in what guests and people see: error
  bodies it answers with, and the stand-in for header values it hides.
  """
  @spec label() :: String.t()
  def label(), do: Application.get_env(:horizon, :label, "horizon")

  @doc """
  What sent a connection from `guest_ip`, as the embedding application
  names it (`c:Horizon.Hooks.origin/2`): within one guest, which of its
  programs, for guests that give each a source address of its own. Nil
  when the application does not say.
  """
  @spec origin(term(), :inet.ip4_address()) :: String.t() | nil
  def origin(session, guest_ip) do
    hooks = hooks()
    if function_exported?(hooks, :origin, 2), do: hooks.origin(session, guest_ip)
  end

  @doc "How a flow is named in logs: its session, and its origin when known (`vm/agent`)."
  @spec who(map()) :: String.t()
  def who(%{origin: origin, session: session}) when is_binary(origin), do: "#{session}/#{origin}"
  def who(%{session: session}), do: to_string(session)

  @doc "`details` for an activity entry about `flow`, with the flow's origin when known."
  @spec tag(map(), map()) :: map()
  def tag(details, %{origin: origin}) when is_binary(origin), do: Map.put(details, :origin, origin)
  def tag(details, _flow), do: details

  @impl true
  def init(opts) do
    Dns.init()

    children = [
      Horizon.Activity,
      {Horizon.Proxy, Keyword.take(opts, [:ca_dir])},
      {Horizon.Git.Ssh, dir: Path.join(Keyword.fetch!(opts, :ca_dir), "ssh")}
    ]

    Supervisor.init(children, strategy: :one_for_one)
  end
end
