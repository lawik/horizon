defmodule Horizon.Rules do
  @moduledoc """
  Host patterns, and the longest-match lookup policies are built from.

  A pattern is a hostname where `*` stands for any run of characters
  (`*.example.com`, `api.*`, or just `*`), matched case-insensitively
  against the whole name. Among several that match, the longest
  pattern wins: `api.example.com` beats `*.example.com` beats `*`.

  Compile once, when the policy changes, and match on every connection.
  """

  @type compiled(value) :: [{Regex.t(), value}]

  @doc "Compiles `{pattern, value}` pairs into a list `match/2` takes, longest pattern first."
  @spec compile([{String.t(), value}]) :: compiled(value) when value: term()
  def compile(rules) do
    rules
    |> Enum.sort_by(fn {pattern, _value} -> -String.length(pattern) end)
    |> Enum.map(fn {pattern, value} -> {pattern(pattern), value} end)
  end

  @doc "The value of the longest pattern matching `host`, or `nil`."
  @spec match(compiled(value), String.t() | nil) :: value | nil when value: term()
  def match(_compiled, nil), do: nil

  def match(compiled, host) do
    host = String.downcase(host)
    Enum.find_value(compiled, fn {pattern, value} -> if Regex.match?(pattern, host), do: value end)
  end

  @doc "Every value whose pattern matches `host`, longest pattern first."
  @spec match_all(compiled(value), String.t() | nil) :: [value] when value: term()
  def match_all(_compiled, nil), do: []

  def match_all(compiled, host) do
    host = String.downcase(host)
    for {pattern, value} <- compiled, Regex.match?(pattern, host), do: value
  end

  @doc "Compiles one host pattern into an anchored, case-insensitive regex."
  @spec pattern(String.t()) :: Regex.t()
  def pattern(pattern) do
    source = pattern |> String.downcase() |> Regex.escape() |> String.replace("\\*", ".*")
    Regex.compile!("\\A#{source}\\z")
  end
end
