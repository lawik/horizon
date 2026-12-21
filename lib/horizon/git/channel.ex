defmodule Horizon.Git.Channel do
  @moduledoc """
  One SSH session at the git door (`Horizon.Git.Ssh`).

  git asks the forge to run `git-upload-pack '<repo>'` (fetch, clone),
  `git-receive-pack '<repo>'` (push) or `git-upload-archive '<repo>'`.
  The guest the session came from is found from the connection's source
  port (`Horizon.Proxy.Flows`); `git_authorize/4` decides. Allowed, the
  same command is run on the real forge, logged in with the key the
  embedding application gave, and bytes are relayed both ways, with flow
  control on both connections. Refused, the reason is written to the
  client's standard error, which git shows as `remote: ...`-free text,
  and the session ends with status 1.

  A shell (`ssh -T git@github.com`) gets a line saying what this is.
  `GIT_PROTOCOL` is passed on to the forge, so git's protocol v2 works;
  other environment requests are refused.
  """

  @behaviour :ssh_server_channel

  alias Horizon.Activity
  alias Horizon.Git.ClientKey
  alias Horizon.Proxy.Flows

  require Logger

  @command ~r/\A(git[- ](?:receive|upload)-pack|git[- ]upload-archive) '?\/?([^']*?)'?\z/
  @repo ~r/\A[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+\z/
  @timeout 20_000

  @impl true
  def init(_args), do: {:ok, %{conn: nil, ch: nil, flow: nil, up: nil, up_ch: nil, env: [], op: nil}}

  @impl true
  def handle_msg({:ssh_channel_up, ch, conn}, state), do: {:ok, %{state | conn: conn, ch: ch, flow: flow(conn)}}

  def handle_msg(_message, state), do: {:ok, state}

  # OTP hands every {:ssh_cm, ...} to this callback, whichever connection
  # it came from, and adjusts the receive window for data itself once it
  # returns. Messages from the forge connection come first.
  @impl true
  def handle_ssh_msg({:ssh_cm, up, message}, %{up: up} = state) when up != nil, do: from_forge(message, state)

  # From the guest. A session runs one command: a second would leave the
  # first one's forge connection open, its output taken for the guest's.
  def handle_ssh_msg({:ssh_cm, conn, {:exec, ch, want_reply, _command}}, %{up: up} = state) when up != nil do
    :ssh_connection.reply_request(conn, want_reply, :failure, ch)
    {:ok, state}
  end

  def handle_ssh_msg({:ssh_cm, conn, {:exec, ch, want_reply, command}}, state) do
    :ssh_connection.reply_request(conn, want_reply, :success, ch)
    state = %{state | conn: conn, ch: ch}

    with %{} = flow <- state.flow || {:error, "#{Horizon.label()}: this door only serves guest connections\n"},
         {:ok, service, repo} <- parse(to_string(command)),
         {:ok, upstream} <- authorize(flow, service, repo),
         {:ok, state} <- connect(state, upstream, to_string(command)) do
      {:ok, %{state | op: {service, repo}}}
    else
      {:error, message} -> refuse(state, message)
    end
  end

  def handle_ssh_msg({:ssh_cm, _conn, {:data, _ch, 0, data}}, %{up: up} = state) when up != nil do
    _ = :ssh_connection.send(up, state.up_ch, data)
    {:ok, state}
  end

  def handle_ssh_msg({:ssh_cm, _conn, {:eof, _ch}}, %{up: up} = state) when up != nil do
    _ = :ssh_connection.send_eof(up, state.up_ch)
    {:ok, state}
  end

  def handle_ssh_msg({:ssh_cm, conn, {:env, ch, want_reply, name, value}}, state) do
    if to_string(name) == "GIT_PROTOCOL" do
      :ssh_connection.reply_request(conn, want_reply, :success, ch)
      {:ok, %{state | env: [{name, value}]}}
    else
      :ssh_connection.reply_request(conn, want_reply, :failure, ch)
      {:ok, state}
    end
  end

  def handle_ssh_msg({:ssh_cm, conn, {:pty, ch, want_reply, _terminal}}, state) do
    :ssh_connection.reply_request(conn, want_reply, :success, ch)
    {:ok, state}
  end

  def handle_ssh_msg({:ssh_cm, conn, {:shell, ch, want_reply}}, state) do
    :ssh_connection.reply_request(conn, want_reply, :success, ch)
    who = if state.flow, do: state.flow.session, else: "unknown"

    refuse(
      %{state | conn: conn, ch: ch},
      "#{Horizon.label()}: this is the git door for #{who}; git fetch and push only, as policy allows.\n"
    )
  end

  def handle_ssh_msg({:ssh_cm, _conn, {:closed, ch}}, state), do: {:stop, ch, state}
  def handle_ssh_msg({:ssh_cm, _conn, _message}, state), do: {:ok, state}

  defp from_forge({:data, _up_ch, type, data}, state) do
    _ = :ssh_connection.send(state.conn, state.ch, type, data)
    {:ok, state}
  end

  defp from_forge({:eof, _up_ch}, state) do
    _ = :ssh_connection.send_eof(state.conn, state.ch)
    {:ok, state}
  end

  defp from_forge({:exit_status, _up_ch, status}, state) do
    _ = :ssh_connection.exit_status(state.conn, state.ch, status)
    {:ok, state}
  end

  defp from_forge({:exit_signal, _up_ch, _signal, _error, _lang}, state) do
    _ = :ssh_connection.exit_status(state.conn, state.ch, 255)
    {:ok, state}
  end

  defp from_forge({:closed, _up_ch}, state), do: {:stop, state.ch, state}
  defp from_forge(_message, state), do: {:ok, state}

  @impl true
  def terminate(_reason, %{up: up}) when up != nil do
    _ = :ssh.close(up)
    :ok
  end

  def terminate(_reason, _state), do: :ok

  @doc "The service and repository (`owner/name`, without `.git`) an exec command asks for."
  @spec parse(String.t()) :: {:ok, :fetch | :push | :archive, String.t()} | {:error, String.t()}
  def parse(command) do
    with [_, service, path] <- Regex.run(@command, String.trim(command)),
         repo = path |> String.trim_trailing("/") |> String.replace_suffix(".git", "") |> String.downcase(),
         true <- repo =~ @repo do
      {:ok, service(service), repo}
    else
      _ -> {:error, "#{Horizon.label()}: only git fetch and push of owner/repository are served here\n"}
    end
  end

  defp service("git-receive-pack"), do: :push
  defp service("git receive-pack"), do: :push
  defp service("git-upload-archive"), do: :archive
  defp service("git upload-archive"), do: :archive
  defp service(_upload_pack), do: :fetch

  defp authorize(flow, service, repo) do
    hooks = Horizon.hooks()
    access = if service == :push, do: :push, else: :fetch

    result =
      cond do
        function_exported?(hooks, :git_authorize, 5) ->
          hooks.git_authorize(flow.session, flow.host, access, repo, flow[:origin])

        function_exported?(hooks, :git_authorize, 4) ->
          hooks.git_authorize(flow.session, flow.host, access, repo)

        true ->
          {:deny, "git is not served for #{flow.host}"}
      end

    summary = "git #{service} #{flow.host}:#{repo}"
    details = Horizon.tag(%{kind: :git, host: flow.host, repo: repo, service: service}, flow)

    case result do
      {:ok, upstream} ->
        Logger.info("#{Horizon.who(flow)}: #{summary} -> allowed")
        Activity.record(flow.session, :request, :git, summary, details)
        {:ok, upstream}

      {:deny, message} ->
        Logger.info("#{Horizon.who(flow)}: #{summary} -> denied")
        Activity.record(flow.session, :request, :deny, summary, details)
        {:error, "#{Horizon.label()}: #{message}\n"}
    end
  end

  defp connect(state, upstream, command) do
    with {:ok, key} <- ClientKey.decode(upstream.key) |> ok_or("the key for #{upstream.host} could not be read"),
         {:ok, up} <-
           :ssh.connect(
             String.to_charlist(upstream.host),
             upstream.port,
             [
               user: String.to_charlist(upstream.user),
               user_interaction: false,
               silently_accept_hosts: false,
               save_accepted_host: false,
               auth_methods: ~c"publickey",
               key_cb: {ClientKey, key: key, fingerprints: upstream.fingerprints}
             ],
             @timeout
           )
           |> ok_or("could not reach #{upstream.host}"),
         {:ok, up_ch} <- :ssh_connection.session_channel(up, @timeout) |> ok_or("#{upstream.host} refused a session"),
         :ok <- set_env(up, up_ch, state.env),
         :success <- :ssh_connection.exec(up, up_ch, String.to_charlist(command), @timeout) do
      {:ok, %{state | up: up, up_ch: up_ch}}
    else
      {:error, message} when is_binary(message) -> {:error, "#{Horizon.label()}: #{message}\n"}
      other -> {:error, "#{Horizon.label()}: the forge refused the command (#{inspect(other)})\n"}
    end
  end

  defp set_env(_up, _ch, []), do: :ok

  defp set_env(up, ch, env) do
    for {name, value} <- env,
        do: :ssh_connection.setenv(up, ch, String.to_charlist(name), String.to_charlist(value), @timeout)

    :ok
  end

  defp ok_or({:ok, value}, _message), do: {:ok, value}
  defp ok_or(:error, message), do: {:error, message}

  defp ok_or({:error, reason}, message) do
    Logger.warning("git door: #{message}: #{inspect(reason)}")
    {:error, message}
  end

  defp flow(conn) do
    case :ssh.connection_info(conn, [:peer]) do
      [{:peer, {_name, {_ip, port}}}] -> Flows.lookup(port)
      [{:peer, {_ip, port}}] -> Flows.lookup(port)
      _ -> nil
    end
  end

  defp refuse(state, text) do
    _ = :ssh_connection.send(state.conn, state.ch, 1, text)
    _ = :ssh_connection.exit_status(state.conn, state.ch, 1)
    _ = :ssh_connection.send_eof(state.conn, state.ch)
    {:stop, state.ch, state}
  end
end
