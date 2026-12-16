defmodule Horizon.Proxy.CA do
  @moduledoc """
  The certificate authority guests are made to trust.

  The CA key is generated on first start and never leaves the host: it
  lives in the `:ca_dir` given to `Horizon`, owner-only, and guests only get
  the certificate. Leaf certificates for intercepted hosts are minted on
  demand during the TLS handshake and cached for the life of the VM.

  Anyone holding `ca.key` can impersonate any site to a guest, and to
  anything else that was told to trust the certificate. Do not install
  the certificate anywhere but in guests.
  """

  use GenServer

  alias X509.Certificate
  alias X509.Certificate.Extension

  @table __MODULE__

  @spec start_link(keyword()) :: GenServer.on_start()
  def start_link(opts), do: GenServer.start_link(__MODULE__, opts, name: __MODULE__)

  @doc "The CA certificate in PEM form, as installed in guests."
  @spec certificate_pem() :: String.t()
  def certificate_pem(), do: :persistent_term.get({__MODULE__, :pem})

  @doc "Path of the CA certificate on the host."
  @spec certificate_path() :: Path.t()
  def certificate_path(), do: Path.join(:persistent_term.get({__MODULE__, :dir}), "ca.pem")

  @doc "`:ssl` server options presenting a certificate for whatever name the client asks for."
  @spec server_options() :: keyword()
  def server_options(), do: [sni_fun: &sni/1, certs_keys: [certs_key("#{Horizon.label()}.invalid")]]

  @doc false
  @spec sni(charlist()) :: keyword()
  def sni(host), do: [certs_keys: [certs_key(to_string(host))]]

  defp certs_key(host) do
    {ca, ca_key, leaf_key, leaf_key_der} = :persistent_term.get({__MODULE__, :keys})

    cert =
      case :ets.lookup(@table, host) do
        [{_host, cert}] ->
          cert

        [] ->
          cert = host |> leaf(ca, ca_key, leaf_key) |> Certificate.to_der()
          :ets.insert(@table, {host, cert})
          cert
      end

    %{cert: cert, key: {:ECPrivateKey, leaf_key_der}}
  end

  # Every leaf shares one key pair: generating a key per host would make
  # the first connection to each one slower and protect nothing, since
  # all of them are ours.
  defp leaf(host, ca, ca_key, leaf_key) do
    alt_name =
      case :inet.parse_address(String.to_charlist(host)) do
        {:ok, ip} -> ip
        {:error, _not_an_ip} -> host
      end

    Certificate.new(X509.PublicKey.derive(leaf_key), "/O=#{Horizon.label()}/CN=intercepted", ca, ca_key,
      template: :server,
      extensions: [subject_alt_name: Extension.subject_alt_name([alt_name])]
    )
  end

  @impl true
  def init(opts) do
    :persistent_term.put({__MODULE__, :dir}, Keyword.fetch!(opts, :ca_dir))
    :ets.new(@table, [:named_table, :public, :set, read_concurrency: true])
    {ca, ca_key} = load_or_create()
    leaf_key = X509.PrivateKey.new_ec(:secp256r1)
    :persistent_term.put({__MODULE__, :keys}, {ca, ca_key, leaf_key, X509.PrivateKey.to_der(leaf_key)})
    :persistent_term.put({__MODULE__, :pem}, Certificate.to_pem(ca))
    {:ok, nil}
  end

  defp load_or_create() do
    cert_path = certificate_path()
    key_path = Path.join(Path.dirname(cert_path), "ca.key")

    with {:ok, cert_pem} <- File.read(cert_path),
         {:ok, key_pem} <- File.read(key_path) do
      {Certificate.from_pem!(cert_pem), X509.PrivateKey.from_pem!(key_pem)}
    else
      {:error, _missing} ->
        key = X509.PrivateKey.new_ec(:secp256r1)
        {:ok, hostname} = :inet.gethostname()

        ca =
          Certificate.self_signed(key, "/O=#{Horizon.label()}/CN=#{Horizon.label()} CA (#{hostname})",
            template: :root_ca
          )

        File.mkdir_p!(Path.dirname(cert_path))
        File.write!(key_path, "")
        File.chmod!(key_path, 0o600)
        File.write!(key_path, X509.PrivateKey.to_pem(key))
        File.write!(cert_path, Certificate.to_pem(ca))
        {ca, key}
    end
  end
end
