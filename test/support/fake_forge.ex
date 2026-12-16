defmodule Horizon.Test.FakeForge do
  @moduledoc """
  An SSH server standing in for a forge in tests: it accepts one client
  key, and answers any command with `ran <command>` on standard output,
  echoes whatever it is sent until end of input, then exits 0.
  """

  @behaviour :ssh_server_channel

  defmodule Keys do
    @moduledoc false
    @behaviour :ssh_server_key_api

    @impl true
    def host_key(algorithm, options), do: :ssh_file.host_key(algorithm, options)

    @impl true
    def is_auth_key(key, _user, options), do: key == options[:key_cb_private][:allowed]
  end

  @doc "Starts the forge; returns its port, its host key fingerprint and the PEM of the key it accepts."
  def start(dir) do
    File.mkdir_p!(dir)
    {_, 0} = System.cmd("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-f", Path.join(dir, "ssh_host_ed25519_key")])
    {_, 0} = System.cmd("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-f", Path.join(dir, "client")])
    {print, 0} = System.cmd("ssh-keygen", ["-l", "-E", "sha256", "-f", Path.join(dir, "ssh_host_ed25519_key.pub")])
    [_bits, fingerprint | _] = String.split(print)
    [{allowed, _}] = :ssh_file.decode(File.read!(Path.join(dir, "client.pub")), :public_key)

    {:ok, daemon} =
      :ssh.daemon(0,
        system_dir: String.to_charlist(dir),
        key_cb: {Keys, allowed: allowed},
        auth_methods: ~c"publickey",
        ssh_cli: {__MODULE__, []},
        subsystems: [],
        ifaddr: {127, 0, 0, 1}
      )

    {:ok, info} = :ssh.daemon_info(daemon)
    %{daemon: daemon, port: info[:port], fingerprint: fingerprint, key: File.read!(Path.join(dir, "client"))}
  end

  @impl true
  def init(_args), do: {:ok, %{}}

  @impl true
  def handle_msg(_message, state), do: {:ok, state}

  @impl true
  def handle_ssh_msg({:ssh_cm, conn, {:exec, ch, want_reply, command}}, state) do
    :ssh_connection.reply_request(conn, want_reply, :success, ch)
    :ssh_connection.send(conn, ch, "ran #{command}\n")
    {:ok, Map.put(state, :conn, conn)}
  end

  def handle_ssh_msg({:ssh_cm, conn, {:data, ch, 0, data}}, state) do
    :ssh_connection.send(conn, ch, "echo " <> data)
    :ssh_connection.adjust_window(conn, ch, byte_size(data))
    {:ok, state}
  end

  def handle_ssh_msg({:ssh_cm, conn, {:eof, ch}}, state) do
    :ssh_connection.exit_status(conn, ch, 0)
    :ssh_connection.send_eof(conn, ch)
    {:stop, ch, state}
  end

  def handle_ssh_msg({:ssh_cm, conn, {:env, ch, want_reply, name, value}}, state) do
    :ssh_connection.reply_request(conn, want_reply, :success, ch)
    :ssh_connection.send(conn, ch, "env #{name}=#{value}\n")
    {:ok, state}
  end

  def handle_ssh_msg({:ssh_cm, _conn, {:closed, ch}}, state), do: {:stop, ch, state}
  def handle_ssh_msg(_message, state), do: {:ok, state}

  @impl true
  def terminate(_reason, _state), do: :ok
end
