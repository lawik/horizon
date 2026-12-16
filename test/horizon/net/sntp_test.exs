defmodule Horizon.Net.SntpTest do
  use ExUnit.Case, async: true

  alias Horizon.Net.Sntp

  test "answers a client request with the given time, echoing its transmit time as originate time" do
    # 2026-01-01T00:00:00.5Z
    now = 1_767_225_600_500_000_000
    sent = <<0xE0000000::32, 0x12345678::32>>
    request = <<0::2, 4::3, 3::3, 0, 6, 0, 0::32, 0::32, 0::32, 0::64, 0::64, 0::64, sent::binary>>

    assert {:ok, reply} = Sntp.answer(request, now)
    assert byte_size(reply) == 48

    <<li::2, version::3, mode::3, stratum, poll, _precision, _delay::32, _dispersion::32, _ref_id::32,
      reference::binary-8, originate::binary-8, receive::binary-8, transmit::binary-8>> = reply

    assert {li, version, mode, poll} == {0, 4, 4, 6}
    assert stratum in 1..15
    assert originate == sent
    assert reference == receive and receive == transmit
    <<seconds::32, fraction::32>> = transmit
    assert seconds == 1_767_225_600 + 2_208_988_800
    assert_in_delta fraction, 0x80000000, 1
  end

  test "ignores what is not a client request" do
    server = <<0::2, 4::3, 4::3, 2, 0::size(46 * 8)>>
    assert Sntp.answer(server, 0) == :ignore
    assert Sntp.answer("short", 0) == :ignore
  end
end
