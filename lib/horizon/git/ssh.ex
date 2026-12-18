defmodule Horizon.Git.Ssh do
  @moduledoc """
  The git door: an SSH server on loopback that guests' git reaches in
  place of a forge.

  The router sends an SSH connection here when the policy gives its host
  the `:git` action (see `Horizon.Hooks`). Guests are told to trust this
  door's host key for the forge's name, so `git clone
  git@github.com:owner/repo` from a guest lands here unchanged. Each
  session is a `Horizon.Git.Channel`: it asks `git_authorize/4` whether
  that VM may fetch or push that repo, and if so relays the session to the
  real forge, logged in with a key the embedding application holds. The
  guest never sees that key, and its own key proves nothing: who it is
  comes from the link its connection arrived on.

  Like the intercepting HTTP listeners, it only answers connections the
  router registered (`Horizon.Proxy.Flows`); anything else on the host
  that connects is refused.

  The host key is generated on first start, `ssh_host_ed25519_key` in the
  directory given as `:dir`.
  """

  use GenServer

  @spec start_link(keyword()) :: GenServer.on_start()
  def start_link(opts), do: GenServer.start_link(__MODULE__, opts, name: __MODULE__)

  @doc "The loopback port the door listens on."
  @spec port() :: :inet.port_number()
  def port(), do: :persistent_term.get({__MODULE__, :port})

  @doc "The door's public host key, as a known_hosts line needs it: `ssh-ed25519 AAAA...`."
  @spec host_public_key() :: String.t()
  def host_public_key(), do: :persistent_term.get({__MODULE__, :public_key})

  @doc "The public host key in `dir`, for a process that is not running the door."
  @spec read_public_key(Path.t()) :: {:ok, String.t()} | {:error, File.posix()}
  def read_public_key(dir) do
    with {:ok, line} <- File.read(Path.join(dir, "ssh_host_ed25519_key.pub")) do
      {:ok, line |> String.split(" ") |> Enum.take(2) |> Enum.join(" ")}
    end
  end

  @impl true
  def init(opts) do
    # The daemon is not linked to this process: it is stopped in
    # terminate/2, which a shutdown only reaches when exits are trapped.
    Process.flag(:trap_exit, true)
    dir = Keyword.fetch!(opts, :dir)
    ensure_host_key!(dir)

    options = [
      system_dir: String.to_charlist(dir),
      key_cb: {Horizon.Git.KeyApi, []},
      auth_methods: ~c"publickey",
      ssh_cli: {Horizon.Git.Channel, []},
      subsystems: [],
      parallel_login: true,
      max_sessions: 100,
      idle_time: :timer.minutes(10),
      ifaddr: {127, 0, 0, 1}
    ]

    {:ok, daemon} = :ssh.daemon(0, options)
    {:ok, info} = :ssh.daemon_info(daemon)
    :persistent_term.put({__MODULE__, :port}, Keyword.fetch!(info, :port))
    {:ok, public_key} = read_public_key(dir)
    :persistent_term.put({__MODULE__, :public_key}, public_key)
    {:ok, daemon}
  end

  @impl true
  def terminate(_reason, daemon) do
    _ = :ssh.stop_daemon(daemon)
    :ok
  end

  defp ensure_host_key!(dir) do
    key = Path.join(dir, "ssh_host_ed25519_key")

    if not File.exists?(key) do
      File.mkdir_p!(dir)
      File.chmod!(dir, 0o700)

      {_, 0} =
        System.cmd("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-C", "#{Horizon.label()} git door", "-f", key],
          stderr_to_stdout: true
        )
    end
  end
end
