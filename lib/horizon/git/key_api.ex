defmodule Horizon.Git.KeyApi do
  @moduledoc """
  The door's host key, and no check on client keys: a guest is known by
  the link its connection came in on (`Horizon.Proxy.Flows`), not by any
  key it holds, so every key is accepted and identity is settled when a
  command arrives (`Horizon.Git.Channel`).
  """

  @behaviour :ssh_server_key_api

  @impl true
  def host_key(algorithm, options), do: :ssh_file.host_key(algorithm, options)

  @impl true
  def is_auth_key(_public_key, _user, _options), do: true
end
