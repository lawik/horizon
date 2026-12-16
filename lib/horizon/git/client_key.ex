defmodule Horizon.Git.ClientKey do
  @moduledoc """
  The forge side of a relayed git session: logs in with the key the
  embedding application holds, and accepts the forge only if its host key
  has one of the expected SHA256 fingerprints. Nothing is read from or
  written to known_hosts files.

  Given as `key_cb: {Horizon.Git.ClientKey, key: key, fingerprints: [...]}`.
  """

  @behaviour :ssh_client_key_api

  @ed25519 {1, 3, 101, 112}
  @ed448 {1, 3, 101, 113}

  @impl true
  def add_host_key(_host, _port, _key, _options), do: :ok

  @impl true
  def is_host_key(key, _host, _port, _algorithm, options), do: known?(key, options)

  @impl true
  def user_key(algorithm, options) do
    key = options[:key_cb_private][:key]
    if algorithm in algorithms(key), do: {:ok, key}, else: {:error, :no_key_for_algorithm}
  end

  defp known?(key, options) do
    fingerprint = :sha256 |> :ssh.hostkey_fingerprint(key) |> to_string()
    fingerprint in Keyword.get(options[:key_cb_private] || [], :fingerprints, [])
  end

  @doc "The SSH public key algorithms a private key can sign for."
  @spec algorithms(term()) :: [atom()]
  def algorithms({:ECPrivateKey, _version, _private, {:namedCurve, @ed25519}, _public, _}), do: [:"ssh-ed25519"]
  def algorithms({:ECPrivateKey, _version, _private, {:namedCurve, @ed448}, _public, _}), do: [:"ssh-ed448"]

  def algorithms({:ECPrivateKey, _version, _private, {:namedCurve, curve}, _public, _}) do
    case curve do
      {1, 2, 840, 10_045, 3, 1, 7} -> [:"ecdsa-sha2-nistp256"]
      {1, 3, 132, 0, 34} -> [:"ecdsa-sha2-nistp384"]
      {1, 3, 132, 0, 35} -> [:"ecdsa-sha2-nistp521"]
      _other -> []
    end
  end

  def algorithms({:RSAPrivateKey, _, _, _, _, _, _, _, _, _, _}), do: [:"rsa-sha2-512", :"rsa-sha2-256", :"ssh-rsa"]
  def algorithms(_key), do: []

  @doc "Decodes a private key from its PEM, OpenSSH or PKCS#8 text."
  @spec decode(String.t()) :: {:ok, term()} | :error
  def decode(text) do
    case :ssh_file.decode(text, :openssh_key_v1) do
      [{key, _attributes} | _] ->
        {:ok, key}

      _ ->
        case :public_key.pem_decode(text) do
          [entry | _] -> {:ok, :public_key.pem_entry_decode(entry)}
          [] -> :error
        end
    end
  rescue
    _ -> :error
  catch
    _, _ -> :error
  end
end
