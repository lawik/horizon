defmodule Horizon.MixProject do
  use Mix.Project

  def project() do
    [
      app: :horizon,
      version: "0.1.0",
      elixir: "~> 1.18",
      elixirc_paths: elixirc_paths(Mix.env()),
      start_permanent: Mix.env() == :prod,
      deps: deps()
    ]
  end

  def application(), do: [extra_applications: [:logger, :ssl, :public_key, :crypto]]

  defp elixirc_paths(:test), do: ["lib", "test/support"]
  defp elixirc_paths(_env), do: ["lib"]

  defp deps() do
    [
      {:bandit, "~> 1.5"},
      {:plug, "~> 1.16"},
      {:finch, "~> 0.19"},
      {:x509, "~> 0.8"},
      {:jason, "~> 1.4"},
      {:credo, "~> 1.7", only: [:dev, :test], runtime: false}
    ]
  end
end
