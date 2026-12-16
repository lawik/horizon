defmodule Horizon.Proxy.CaptureTest do
  use ExUnit.Case, async: false

  alias Horizon.Proxy.Capture
  alias Horizon.TestHooks

  setup do
    TestHooks.reset()
    Capture.clear()

    on_exit(fn ->
      TestHooks.reset()
      Capture.clear()
    end)
  end

  defp synced(), do: :sys.get_state(Capture)

  defp exchange(session, body \\ "{}") do
    id =
      Capture.begin(session, "POST", "https://api.example.com/v1/messages", [{"content-type", "application/json"}], [])

    Capture.finish(id, %{
      status: 200,
      request_body: body,
      request_size: byte_size(body),
      response_headers: [{"content-type", "application/json"}],
      response_body: ~s({"ok":true}),
      response_size: 11
    })

    id
  end

  test "nothing is kept while capture is off" do
    assert Capture.begin("work", "GET", "https://example.com/", [], []) == nil
    synced()
    assert Capture.list() == []
  end

  test "an exchange is pending until it finishes, and keeps no value the policy set" do
    TestHooks.put_setting(:capture_traffic, true)

    headers = [{"authorization", "Bearer real-secret"}, {"user-agent", "claude-cli"}]
    id = Capture.begin("work", "POST", "https://api.example.com/v1/messages", headers, ["authorization"])
    synced()

    assert [%{id: ^id, state: :pending, session: "work", method: "POST"}] = Capture.list("work")
    exchange = Capture.get(id)
    assert {"authorization", "(set by horizon, not kept)"} in exchange.request_headers
    assert {"user-agent", "claude-cli"} in exchange.request_headers
    refute inspect(exchange) =~ "real-secret"

    Capture.finish(id, %{status: 201, request_body: "hi", request_size: 2, response_body: "ok", response_size: 2})
    synced()

    assert [%{state: :done, status: 201, duration_ms: duration}] = Capture.list("work")
    assert is_integer(duration)
    assert %{request_body: "hi", response_body: "ok", injected: ["authorization"]} = Capture.get(id)
  end

  test "sessions are listed apart and cleared apart" do
    TestHooks.put_setting(:capture_traffic, true)
    exchange("one")
    exchange("two")
    synced()

    assert [%{session: "one"}] = Capture.list("one")
    assert length(Capture.list()) == 2

    Capture.clear("one")
    assert Capture.list("one") == []
    assert [%{session: "two"}] = Capture.list()
  end

  test "the oldest exchanges go once the memory limit is passed, the newest stays" do
    TestHooks.put_setting(:capture_traffic, true)
    TestHooks.put_setting(:capture_memory_mb, 1)
    body = :binary.copy("x", 400_000)

    first = exchange("work", body)
    second = exchange("work", body)
    third = exchange("work", body)
    synced()

    assert Capture.get(first) == nil
    assert Capture.get(second)
    assert Capture.get(third)
    assert Capture.stats().bytes < 1_048_576

    # Alone over the limit, it is still kept.
    huge = exchange("work", :binary.copy("x", 2_000_000))
    synced()
    assert [%{id: ^huge}] = Capture.list()
  end

  describe "readable/3" do
    test "JSON is pretty-printed in its own key order" do
      assert {:text, text, []} = Capture.readable([{"content-type", "application/json"}], ~s({"b":1,"a":[2]}), 15)
      assert text == "{\n  \"b\": 1,\n  \"a\": [\n    2\n  ]\n}"
    end

    test "compressed bodies are decompressed, even when cut off" do
      # Compressible, but not so much that half the stream is only its
      # header and tables.
      json = Jason.encode!(%{text: Enum.map_join(1..3_000, " ", &Integer.to_string/1)})
      gzip = :zlib.gzip(json)
      headers = [{"content-type", "application/json"}, {"content-encoding", "gzip"}]

      assert {:text, text, ["gzip decompressed"]} = Capture.readable(headers, gzip, byte_size(gzip))
      assert text =~ ~s("text": "1 2 3 4)

      cut = binary_part(gzip, 0, div(byte_size(gzip), 2))
      assert {:text, partial, notes} = Capture.readable(headers, cut, byte_size(gzip))
      assert "gzip decompressed as far as it goes" in notes
      assert hd(notes) =~ "of #{byte_size(gzip)} bytes kept"
      # Cut off, it is no longer JSON, so it is shown as it decompressed.
      assert partial =~ ~s({"text":"1 2 3 4)

      zstd = IO.iodata_to_binary(:zstd.compress("plain zstd"))
      assert {:text, "plain zstd", ["zstd decompressed"]} = Capture.readable([{"content-encoding", "zstd"}], zstd, 1)

      deflate = :zlib.compress("zlib deflate")
      assert {:text, "zlib deflate", _notes} = Capture.readable([{"content-encoding", "deflate"}], deflate, 1)
    end

    test "what cannot be read as text says why" do
      assert {:binary, []} = Capture.readable([], <<0, 1, 2, 255>>, 4)
      assert {:binary, [note]} = Capture.readable([{"content-encoding", "br"}], <<0x8B, 0, 0x80, 0xFF>>, 4)
      assert note =~ "br compressed"
      assert {:binary, [_note]} = Capture.readable([{"content-encoding", "gzip"}], <<0xFF, 0xFE, 1>>, 3)
    end

    test "values the policy adds are masked, inside compressed bodies too" do
      echo = :zlib.gzip(~s({"headers":{"Authorization":"Bearer sk-ant-secret-token","X-Key":"sk-ant-secret-token"}}))
      headers = [{"content-type", "application/json"}, {"content-encoding", "gzip"}]

      assert {:text, text, _notes} = Capture.readable(headers, echo, byte_size(echo), ["Bearer sk-ant-secret-token"])
      refute text =~ "secret"
      assert text =~ ~s("Authorization": "**************************")
      assert text =~ ~s("X-Key": "*******************")

      assert Capture.blank("short=abc", ["abc"]) == "short=abc"
    end

    test "a body cut off inside a character is still text" do
      assert {:text, text, _notes} = Capture.readable([], binary_part("grönt", 0, 3), 6)
      assert text =~ "gr"
    end
  end
end
