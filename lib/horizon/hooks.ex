defmodule Horizon.Hooks do
  @moduledoc """
  What the embedding application decides for the data plane.

  Every callback is on the connection or request path, so each must
  answer from memory (ETS, `:persistent_term`), never from disk or a
  database, and never block.

  `session` is whatever the application named the guest's link with
  (`nil` for traffic not tied to a link): policy is per guest.
  """

  @type session :: String.t() | nil
  @type action :: :mitm | :passthrough | :deny
  @type kind :: :tls | :http | :unknown | :dns
  @type headers :: [{String.t(), String.t()}]

  @doc """
  What to do with a connection of `kind` to `host` on `port`. For
  `:dns`, anything but `:deny` lets the name resolve. `host` is `nil`
  when nothing named the destination.
  """
  @callback decide(session(), kind(), host :: String.t() | nil, :inet.port_number()) :: action() | :allow

  @doc """
  The headers of a request `session` makes to `host`, changed as the
  policy says: this is where credentials held on the host are added.
  """
  @callback apply_headers(headers(), session(), host :: String.t()) :: headers()

  @doc "The names of the headers `apply_headers/3` sets for `host`."
  @callback injected_headers(session(), host :: String.t()) :: [String.t()]

  @doc "The values `apply_headers/3` sets for `host`, which are blanked wherever traffic is shown."
  @callback injected_values(session(), host :: String.t()) :: [String.t()]

  @doc """
  The data plane's own settings:

    * `:allow_private_networks`: whether guests may reach private,
      loopback and link-local addresses
    * `:capture_traffic`: whether whole intercepted exchanges are kept
    * `:capture_body_kb`: how much of each body capture keeps
    * `:capture_memory_mb`: how much memory capture may use
  """
  @callback setting(:allow_private_networks | :capture_traffic | :capture_body_kb | :capture_memory_mb) :: term()

  @doc """
  Whether `address`:`port` is where the embedding application's own
  control plane listens. Guests are never let through to it, whatever
  the policy says.
  """
  @callback control_plane?(:inet.ip4_address(), :inet.port_number()) :: boolean()

  @doc """
  Announces an event, for UIs to follow without polling:

    * `{:activity, session}` with `{:activity, entry}`, for every entry
      `Horizon.Activity` records
    * `:traffic` with `{:traffic, summary}` and `{:traffic_cleared,
      session}`, from `Horizon.Proxy.Capture`

  Must not fail when nobody listens.
  """
  @callback broadcast(topic :: :traffic | {:activity, String.t()}, message :: term()) :: :ok
end
