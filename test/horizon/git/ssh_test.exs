defmodule Horizon.Git.SshTest do
  @moduledoc """
  The git door, reached the way the data plane reaches it: a loopback
  connection registered as a guest flow. The forge is
  `Horizon.Test.FakeForge`.
  """
  use ExUnit.Case, async: false

  alias Horizon.Git.Channel
  alias Horizon.Proxy.Flows
  alias Horizon.Test.FakeForge
  alias Horizon.TestHooks

  @moduletag :tmp_dir

  setup %{tmp_dir: dir} do
    forge = FakeForge.start(Path.join(dir, "forge"))
    on_exit(fn -> :ssh.stop_daemon(forge.daemon) end)

    # The guest's own key: any will do, it proves nothing at the door.
    guest_dir = Path.join(dir, "guest")
    File.mkdir_p!(guest_dir)
    {_, 0} = System.cmd("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-f", Path.join(guest_dir, "id_ed25519")])

    TestHooks.reset()
    on_exit(&TestHooks.reset/0)
    %{forge: forge, guest_dir: guest_dir}
  end

  defp grant(forge, test) do
    TestHooks.put_git(fn session, host, access, repo ->
      send(test, {:authorize, session, host, access, repo})

      if repo == "owner/allowed",
        do:
          {:ok, %{host: "127.0.0.1", port: forge.port, user: "git", key: forge.key, fingerprints: [forge.fingerprint]}},
        else: {:deny, "#{session} may not touch #{repo}"}
    end)
  end

  # Connects as the guest, from a loopback port registered as its flow
  # before any session is opened, as the data plane registers it.
  defp guest(guest_dir, opts \\ []) do
    {:ok, conn} =
      :ssh.connect(~c"127.0.0.1", Horizon.Git.Ssh.port(),
        user: ~c"git",
        user_dir: String.to_charlist(guest_dir),
        silently_accept_hosts: true,
        save_accepted_host: false,
        user_interaction: false
      )

    if Keyword.get(opts, :register, true) do
      [{:sockname, {_ip, port}}] = :ssh.connection_info(conn, [:sockname])

      flow = %{
        session: "vm1",
        kind: :ssh,
        host: "github.com",
        alpn: [],
        dst_ip: <<140, 82, 121, 4>>,
        dst_port: 22,
        conn: self()
      }

      flow = if origin = opts[:origin], do: Map.put(flow, :origin, origin), else: flow
      :ok = Flows.register_port(port, flow)
    end

    conn
  end

  defp run(conn, command, input \\ nil, env \\ []) do
    {:ok, ch} = :ssh_connection.session_channel(conn, 5_000)
    for {name, value} <- env, do: :ssh_connection.setenv(conn, ch, name, value, 5_000)
    :success = :ssh_connection.exec(conn, ch, command, 5_000)
    if input, do: :ssh_connection.send(conn, ch, input)
    :ssh_connection.send_eof(conn, ch)
    collect(conn, ch, %{out: "", err: "", status: nil})
  end

  defp collect(conn, ch, acc) do
    receive do
      {:ssh_cm, ^conn, {:data, ^ch, 0, data}} -> collect(conn, ch, %{acc | out: acc.out <> data})
      {:ssh_cm, ^conn, {:data, ^ch, 1, data}} -> collect(conn, ch, %{acc | err: acc.err <> data})
      {:ssh_cm, ^conn, {:exit_status, ^ch, status}} -> collect(conn, ch, %{acc | status: status})
      {:ssh_cm, ^conn, {:closed, ^ch}} -> acc
      {:ssh_cm, ^conn, _other} -> collect(conn, ch, acc)
    after
      5_000 -> flunk("the session never closed: #{inspect(acc)}")
    end
  end

  test "an allowed fetch is relayed to the forge with the injected key, both ways", %{
    forge: forge,
    guest_dir: guest_dir
  } do
    grant(forge, self())
    conn = guest(guest_dir)

    result = run(conn, ~c"git-upload-pack 'owner/allowed.git'", "want abc\n", [{~c"GIT_PROTOCOL", ~c"version=2"}])

    assert_received {:authorize, "vm1", "github.com", :fetch, "owner/allowed"}
    assert result.out =~ "env GIT_PROTOCOL=version=2"
    assert result.out =~ "ran git-upload-pack 'owner/allowed.git'"
    assert result.out =~ "echo want abc"
    assert result.status == 0
  end

  test "a session runs one command: a second is refused", %{forge: forge, guest_dir: guest_dir} do
    grant(forge, self())
    conn = guest(guest_dir)
    {:ok, ch} = :ssh_connection.session_channel(conn, 5_000)

    :success = :ssh_connection.exec(conn, ch, ~c"git-upload-pack 'owner/allowed.git'", 5_000)
    assert :ssh_connection.exec(conn, ch, ~c"git-receive-pack 'owner/allowed.git'", 5_000) == :failure
    :ssh_connection.send_eof(conn, ch)

    assert collect(conn, ch, %{out: "", err: "", status: nil}).status == 0
    assert_received {:authorize, "vm1", "github.com", :fetch, "owner/allowed"}
    refute_received {:authorize, "vm1", "github.com", :push, _repo}
  end

  test "the hooks are told which agent is asking", %{forge: forge, guest_dir: guest_dir} do
    test = self()

    TestHooks.put_git(fn _session, _host, _access, repo, origin ->
      send(test, {:authorize, repo, origin})
      {:ok, %{host: "127.0.0.1", port: forge.port, user: "git", key: forge.key, fingerprints: [forge.fingerprint]}}
    end)

    assert run(guest(guest_dir, origin: "bot"), ~c"git-upload-pack 'owner/allowed.git'").status == 0
    assert_received {:authorize, "owner/allowed", "bot"}

    assert run(guest(guest_dir), ~c"git-upload-pack 'owner/allowed.git'").status == 0
    assert_received {:authorize, "owner/allowed", nil}
  end

  test "a push is authorized as a push", %{forge: forge, guest_dir: guest_dir} do
    grant(forge, self())
    result = run(guest(guest_dir), ~c"git-receive-pack '/owner/allowed'")
    assert_received {:authorize, "vm1", "github.com", :push, "owner/allowed"}
    assert result.status == 0
  end

  test "a repository the policy does not grant is refused with its reason", %{forge: forge, guest_dir: guest_dir} do
    grant(forge, self())
    result = run(guest(guest_dir), ~c"git-upload-pack 'owner/other.git'")
    assert result.err == "horizon: vm1 may not touch owner/other\n"
    assert result.status == 1
    assert result.out == ""
  end

  test "a forge whose host key is not the expected one is not talked to", %{forge: forge, guest_dir: guest_dir} do
    TestHooks.put_git(fn _s, _h, _a, _r ->
      {:ok, %{host: "127.0.0.1", port: forge.port, user: "git", key: forge.key, fingerprints: ["SHA256:not-it"]}}
    end)

    result = run(guest(guest_dir), ~c"git-upload-pack 'owner/allowed.git'")
    assert result.err =~ "could not reach 127.0.0.1"
    assert result.status == 1
  end

  test "a connection the router did not register is refused", %{forge: forge, guest_dir: guest_dir} do
    grant(forge, self())
    result = run(guest(guest_dir, register: false), ~c"git-upload-pack 'owner/allowed.git'")
    assert result.err =~ "only serves guest connections"
    refute_received {:authorize, _, _, _, _}
  end

  test "commands are read the way git sends them" do
    assert {:ok, :fetch, "nervescloud/marketing"} = Channel.parse("git-upload-pack 'nervescloud/marketing.git'")
    assert {:ok, :push, "nervescloud/marketing"} = Channel.parse("git-receive-pack '/NervesCloud/Marketing'")
    assert {:ok, :archive, "a/b"} = Channel.parse("git upload-archive 'a/b.git'")
    assert {:error, _} = Channel.parse("rm -rf /")
    assert {:error, _} = Channel.parse("git-upload-pack '../etc/passwd'")
  end
end
