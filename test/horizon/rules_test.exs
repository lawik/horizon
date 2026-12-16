defmodule Horizon.RulesTest do
  use ExUnit.Case, async: true

  alias Horizon.Rules

  test "the longest matching pattern wins, whatever order the rules came in" do
    rules = Rules.compile([{"*", :deny}, {"api.example.com", :passthrough}, {"*.example.com", :mitm}])

    assert Rules.match(rules, "api.example.com") == :passthrough
    assert Rules.match(rules, "www.example.com") == :mitm
    assert Rules.match(rules, "example.org") == :deny
  end

  test "patterns match whole names, case-insensitively, with dots taken literally" do
    rules = Rules.compile([{"*.Example.com", :mitm}])

    assert Rules.match(rules, "WWW.example.COM") == :mitm
    assert Rules.match(rules, "example.com") == nil
    assert Rules.match(rules, "www.example.com.evil.net") == nil
    assert Rules.match(rules, "wwwXexampleXcom") == nil
    assert Rules.match(rules, nil) == nil
  end

  test "match_all gives every match, most specific first" do
    rules = Rules.compile([{"*", 1}, {"*.example.com", 2}, {"api.example.com", 3}])
    assert Rules.match_all(rules, "api.example.com") == [3, 2, 1]
  end
end
