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
  @type action :: :mitm | :passthrough | :deny | :git
  @type kind :: :tls | :http | :ssh | :unknown | :dns | :udp
  @type headers :: [{String.t(), String.t()}]

  @doc """
  What to do with a connection of `kind` to `host` on `port`. For
  `:dns`, anything but `:deny` lets the name resolve. `:git` sends an
  `:ssh` connection to the git door (`Horizon.Git.Ssh`), which serves git
  fetches and pushes as `git_authorize/4` (or `/5`) allows; for any other kind it
  means passthrough. For `:udp` (asked only of links given a `:datagram`
  function), only `:passthrough` relays it; anything else drops it.
  `host` is `nil` when nothing named the destination.
  """
  @callback decide(session(), kind(), host :: String.t() | nil, :inet.port_number()) :: action() | :allow

  @doc """
  The headers of a request `session` makes to `host`, changed as the
  policy says: this is where credentials held on the host are added.
  """
  @callback apply_headers(headers(), session(), host :: String.t()) :: headers()

  @doc """
  `apply_headers/3` for a policy that tells apart what in the guest sent
  a request: given its `origin` (`c:origin/2`, nil when unknown). When
  exported it is called instead of `apply_headers/3`. Optional.
  """
  @callback apply_headers(headers(), session(), host :: String.t(), origin :: String.t() | nil) ::
              headers()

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

  @typedoc """
  Where an authorized git operation is relayed to: the forge's SSH
  endpoint, the user to log in as, the private key to log in with (PEM,
  OpenSSH or PKCS#8), and the SHA256 fingerprints its host key may have
  (`"SHA256:..."`, as `ssh-keygen -l` prints them).
  """
  @type git_upstream :: %{
          host: String.t(),
          port: :inet.port_number(),
          user: String.t(),
          key: String.t(),
          fingerprints: [String.t()]
        }

  @doc """
  Whether `session` may `fetch` or `push` `repo` (`owner/name`, no
  `.git`) on `host`, a forge its connection was sent to the git door for
  (the `:git` action). Optional: without it every git operation is
  refused. The message of a refusal is shown to the guest's git.
  """
  @callback git_authorize(session(), host :: String.t(), :fetch | :push, repo :: String.t()) ::
              {:ok, git_upstream()} | {:deny, String.t()}

  @doc """
  `git_authorize/4` given the `origin` of the connection (`c:origin/2`,
  nil when unknown), for a key that is one agent's or service's rather
  than the whole session's. When defined it is asked instead of
  `git_authorize/4`.
  """
  @callback git_authorize(
              session(),
              host :: String.t(),
              :fetch | :push,
              repo :: String.t(),
              origin :: String.t() | nil
            ) ::
              {:ok, git_upstream()} | {:deny, String.t()}

  @doc """
  Looks at an intercepted request before it is relayed, and may answer it
  instead: `{:respond, status, headers, body}` goes back to the guest and
  nothing is sent upstream. `path` includes the query string. Optional:
  without it every request is relayed.
  """
  @callback check_request(session(), method :: String.t(), host :: String.t(), path :: String.t()) ::
              :allow | {:respond, 100..599, headers(), iodata()}

  @doc """
  `check_request/4` given the request's `origin` (`c:origin/2`, nil when
  unknown). When exported it is called instead of `check_request/4`.
  Optional.
  """
  @callback check_request(
              session(),
              method :: String.t(),
              host :: String.t(),
              path :: String.t(),
              origin :: String.t() | nil
            ) :: :allow | {:respond, 100..599, headers(), iodata()}

  @doc """
  Has the last say over an allowed request's headers, after
  `apply_headers/3`, with its method and whole URL
  (`https://host:443/path?query`): for credentials that sign the request
  rather than travel in it, such as AWS Signature Version 4. The body is
  streamed and not available. Optional.
  """
  @callback sign_request(session(), method :: String.t(), url :: String.t(), headers()) :: headers()

  @doc """
  Answers a guest's lookup of `name` with `address` instead of relaying it,
  or `:default` to relay it as usual. For names the guest is to reach
  through the data plane though the world does not resolve them, such as
  a forge the host reaches over a private network. The name is remembered
  for the address like any resolved name. Optional.
  """
  @callback resolve(session(), name :: String.t()) :: {:ok, :inet.ip4_address()} | :default

  @doc """
  Names what in the guest sent a connection from `guest_ip`, for logs and
  activity: for guests that give each of their programs (agents) a source
  address of their own, within the guest's subnet. Nil when unknown.
  """
  @callback origin(session(), guest_ip :: :inet.ip4_address()) :: String.t() | nil

  @doc """
  Whether an allowed request's body is to be changed before it is
  relayed: nil to stream it through as it is (the usual case), or a
  function given the whole body that returns the body to send instead.
  The body is then read in full first, and `content-length` set to fit.
  `path` includes the query string. A body sent with gzip or zstd is
  given decoded, and sent on uncompressed if the function changes it;
  bodies with any other `content-encoding` are never offered. Optional.
  """
  @callback rewrite_body(session(), method :: String.t(), host :: String.t(), path :: String.t()) ::
              (binary() -> iodata()) | nil

  @doc """
  Answers an allowed request from what it sends, instead of relaying it:
  nil to go on as usual, or a function given the whole request body that
  returns the answer. For answers that depend on the body, such as an
  OAuth token endpoint answering a refresh with the placeholder that
  names the same login. Asked after `check_request`, which answers
  without reading the body. `path` includes the query string. Optional.
  """
  @callback answer_request(session(), method :: String.t(), host :: String.t(), path :: String.t()) ::
              (binary() -> {:respond, 100..599, headers(), iodata()}) | nil

  @doc """
  Is told of each relayed request's response as it starts, with the
  request's headers as the guest sent them (before `apply_headers/3`) and
  the status and headers the upstream answered with: for a host to learn
  from answers, such as a credential that hit a limit. It must be quick:
  the response waits on it. Returning `:retry` has the request sent
  again instead, with `apply_headers` asked anew (to put another
  credential in), and the answer begun dropped unseen by the guest: for
  a request whose body was read whole (`rewrite_body/4`) or that has
  none, at most twice; otherwise the answer goes on to the guest. Any
  other return is ignored. Optional.
  """
  @callback observe_response(
              session(),
              host :: String.t(),
              request_headers :: headers(),
              status :: 100..599,
              response_headers :: headers()
            ) :: :retry | term()

  @optional_callbacks git_authorize: 4,
                      observe_response: 5,
                      git_authorize: 5,
                      answer_request: 4,
                      check_request: 4,
                      check_request: 5,
                      apply_headers: 4,
                      sign_request: 4,
                      resolve: 2,
                      origin: 2,
                      rewrite_body: 4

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
