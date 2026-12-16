defmodule Horizon.Proxy.Capture do
  @moduledoc """
  Whole requests and responses of intercepted traffic, kept while the
  `capture_traffic` setting is on, for seeing what an agent really sends
  and what comes back.

  `Horizon.Proxy.Http` begins an exchange when it starts relaying a
  request and finishes it when the response has ended, so a streamed
  response shows as pending until its stream ends. Each body is kept up
  to `capture_body_kb`, and once everything kept passes
  `capture_memory_mb` the oldest exchanges are dropped. Like
  `Horizon.Activity` this is memory only, for inspecting and not an
  audit log: it is gone when the service restarts.

  Header values set by the policy are never kept, since that is where
  credentials held on the host go; the exchange names those headers
  instead. A server can echo them back, so they are also blanked out of
  bodies as they are kept and again, with the policy's current values,
  when a compressed body is unpacked to be shown. Everything else is
  kept as sent, including any credential the guest itself sends.
  Passed-through connections cannot be read, so only intercepted ones
  are captured.

  Exchanges are announced through `c:Horizon.Hooks.broadcast/2` under `:traffic` as
  they begin and as they finish, without their bodies.
  """

  use GenServer

  @table __MODULE__
  @max_exchanges 5_000
  @decoded_limit 8_388_608

  @doc "What a hidden header value is shown as."
  @spec hidden() :: String.t()
  def hidden(), do: "(set by #{Horizon.label()}, not kept)"

  @type id :: pos_integer()
  @type headers :: [{String.t(), String.t()}]

  @typedoc "What lists show: an exchange without its headers and bodies."
  @type summary :: %{
          id: id(),
          session: String.t(),
          at: DateTime.t(),
          method: String.t(),
          url: String.t(),
          state: :pending | :done,
          status: non_neg_integer() | nil,
          error: String.t() | nil,
          duration_ms: non_neg_integer() | nil,
          request_size: non_neg_integer(),
          response_size: non_neg_integer(),
          content_type: String.t() | nil
        }

  @typedoc """
  A summary plus the request as it went upstream and the response as it
  came back. Bodies are cut off at the limit; the sizes are whole.
  """
  @type exchange :: %{
          id: id(),
          session: String.t(),
          at: DateTime.t(),
          method: String.t(),
          url: String.t(),
          state: :pending | :done,
          status: non_neg_integer() | nil,
          error: String.t() | nil,
          duration_ms: non_neg_integer() | nil,
          request_headers: headers(),
          injected: [String.t()],
          request_body: binary(),
          request_size: non_neg_integer(),
          response_headers: headers(),
          response_body: binary(),
          response_size: non_neg_integer(),
          started: integer()
        }

  @spec start_link(keyword()) :: GenServer.on_start()
  def start_link(_opts), do: GenServer.start_link(__MODULE__, nil, name: __MODULE__)

  @doc "Whether new requests are captured."
  @spec enabled?() :: boolean()
  def enabled?(), do: Horizon.hooks().setting(:capture_traffic)

  @doc "How many bytes of each body are kept."
  @spec body_limit() :: pos_integer()
  def body_limit(), do: Horizon.hooks().setting(:capture_body_kb) * 1024

  @doc """
  Begins an exchange for a request `session` is making, if capture is
  on, and returns the id to finish it with. `headers` are the request's
  headers as they go upstream; the values of those named in `injected`,
  which the policy set, are not kept.
  """
  @spec begin(String.t() | nil, String.t(), String.t(), headers(), [String.t()]) :: id() | nil
  def begin(nil, _method, _url, _headers, _injected), do: nil

  def begin(session, method, url, headers, injected) do
    if enabled?() do
      id = System.unique_integer([:monotonic, :positive])

      exchange = %{
        id: id,
        session: session,
        at: DateTime.utc_now(),
        method: method,
        url: url,
        state: :pending,
        status: nil,
        error: nil,
        duration_ms: nil,
        request_headers: for({name, value} <- headers, do: {name, if(name in injected, do: hidden(), else: value)}),
        injected: injected,
        request_body: "",
        request_size: 0,
        response_headers: [],
        response_body: "",
        response_size: 0,
        started: System.monotonic_time(:millisecond)
      }

      GenServer.cast(__MODULE__, {:begin, exchange})
      id
    end
  end

  @doc """
  Finishes exchange `id` with what became of it: any of `:status`,
  `:error`, `:request_body`, `:request_size`, `:response_headers`,
  `:response_body` and `:response_size`. A `nil` id is ignored.
  """
  @spec finish(id() | nil, map()) :: :ok
  def finish(nil, _result), do: :ok
  def finish(id, result), do: GenServer.cast(__MODULE__, {:finish, id, result})

  @doc "Exchanges of `session`, or of every session, newest first."
  @spec list(String.t() | nil, pos_integer()) :: [summary()]
  def list(session \\ nil, limit \\ 500) do
    case :ets.select_reverse(@table, [{{:_, session || :_, :"$1", :_, :_}, [], [:"$1"]}], limit) do
      {summaries, _continuation} -> summaries
      :"$end_of_table" -> []
    end
  end

  @doc "Exchange `id` in full, if it is still kept."
  @spec get(id()) :: exchange() | nil
  def get(id) do
    case :ets.lookup(@table, id) do
      [{_id, _session, _summary, exchange, _size}] -> exchange
      [] -> nil
    end
  end

  @doc "How many exchanges are kept, and roughly how much memory they take."
  @spec stats() :: %{count: non_neg_integer(), bytes: non_neg_integer()}
  def stats(), do: GenServer.call(__MODULE__, :stats)

  @doc "Drops the exchanges of `session`, or every exchange."
  @spec clear(String.t() | nil) :: :ok
  def clear(session \\ nil), do: GenServer.call(__MODULE__, {:clear, session})

  @doc """
  A body as it can be shown: decompressed, and pretty-printed when it is
  JSON. `size` is how big the whole body was. Returns `{:text, text,
  notes}` or `{:binary, notes}`, where the notes say what was done to the
  body or could not be.
  """
  @spec readable(headers(), binary(), non_neg_integer(), [String.t()]) ::
          {:text, String.t(), [String.t()]} | {:binary, [String.t()]}
  def readable(headers, body, size, blanked \\ []) do
    notes = if size > byte_size(body), do: ["first #{byte_size(body)} of #{size} bytes kept"], else: []
    {body, notes} = decode(header(headers, "content-encoding"), body, notes)
    body = blank(body, blanked)

    if text?(body),
      do: {:text, pretty(header(headers, "content-type"), String.replace_invalid(body)), notes},
      else: {:binary, notes}
  end

  @doc """
  `body` with each of `values`, and the credential in values like
  `Bearer <token>` on its own, masked by as many asterisks, so that sizes
  still add up. Values shorter than 8 bytes are left, as they would
  match by chance.
  """
  @spec blank(binary(), [String.t()]) :: binary()
  def blank(body, values) do
    values
    |> Enum.flat_map(&[&1 | credential(&1)])
    |> Enum.filter(&(byte_size(&1) >= 8))
    |> Enum.uniq()
    |> Enum.sort_by(&byte_size/1, :desc)
    |> Enum.reduce(body, fn value, body ->
      :binary.replace(body, value, :binary.copy("*", byte_size(value)), [:global])
    end)
  end

  defp credential(value) do
    case String.split(value, " ", parts: 2) do
      [_scheme, credential] -> [credential]
      _one_word -> []
    end
  end

  @doc "The value of header `name` in `headers`, if there is one."
  @spec header(headers(), String.t()) :: String.t() | nil
  def header(headers, name),
    do: Enum.find_value(headers, fn {key, value} -> if String.downcase(key) == name, do: value end)

  @impl true
  def init(nil) do
    :ets.new(@table, [:named_table, :ordered_set, :protected, read_concurrency: true])
    {:ok, %{bytes: 0}}
  end

  @impl true
  def handle_cast({:begin, exchange}, state), do: {:noreply, state |> store(exchange) |> trim()}

  def handle_cast({:finish, id, result}, state) do
    case :ets.lookup(@table, id) do
      [{^id, _session, _summary, exchange, size}] ->
        exchange =
          exchange
          |> Map.merge(result)
          |> Map.merge(%{state: :done, duration_ms: System.monotonic_time(:millisecond) - exchange.started})

        {:noreply, %{state | bytes: state.bytes - size} |> store(exchange) |> trim()}

      [] ->
        {:noreply, state}
    end
  end

  @impl true
  def handle_call(:stats, _from, state), do: {:reply, %{count: :ets.info(@table, :size), bytes: state.bytes}, state}

  def handle_call({:clear, nil}, _from, _state) do
    :ets.delete_all_objects(@table)
    Horizon.hooks().broadcast(:traffic, {:traffic_cleared, nil})
    {:reply, :ok, %{bytes: 0}}
  end

  def handle_call({:clear, session}, _from, state) do
    freed = :ets.select(@table, [{{:_, session, :_, :_, :"$1"}, [], [:"$1"]}]) |> Enum.sum()
    :ets.match_delete(@table, {:_, session, :_, :_, :_})
    Horizon.hooks().broadcast(:traffic, {:traffic_cleared, session})
    {:reply, :ok, %{state | bytes: state.bytes - freed}}
  end

  defp store(state, exchange) do
    size = size(exchange)
    summary = summary(exchange)
    :ets.insert(@table, {exchange.id, exchange.session, summary, exchange, size})
    Horizon.hooks().broadcast(:traffic, {:traffic, summary})
    %{state | bytes: state.bytes + size}
  end

  # The newest exchange is always kept, even when it alone is over the
  # limit, so that what was just captured can be looked at.
  defp trim(state) do
    count = :ets.info(@table, :size)

    if count > 1 and (count > @max_exchanges or state.bytes > Horizon.hooks().setting(:capture_memory_mb) * 1_048_576) do
      oldest = :ets.first(@table)
      [{_id, _session, _summary, _exchange, size}] = :ets.lookup(@table, oldest)
      :ets.delete(@table, oldest)
      trim(%{state | bytes: state.bytes - size})
    else
      state
    end
  end

  defp summary(exchange) do
    exchange
    |> Map.take([
      :id,
      :session,
      :at,
      :method,
      :url,
      :state,
      :status,
      :error,
      :duration_ms,
      :request_size,
      :response_size
    ])
    |> Map.put(:content_type, header(exchange.response_headers, "content-type"))
  end

  defp size(exchange) do
    headers =
      for {name, value} <- exchange.request_headers ++ exchange.response_headers, reduce: 0 do
        total -> total + byte_size(name) + byte_size(value)
      end

    byte_size(exchange.request_body) + byte_size(exchange.response_body) + byte_size(exchange.url) + headers + 512
  end

  ## Making bodies readable

  defp decode(nil, body, notes), do: {body, notes}

  defp decode(encoding, body, notes) do
    case encoding |> String.trim() |> String.downcase() do
      plain when plain in ["", "identity"] -> {body, notes}
      gzip when gzip in ["gzip", "x-gzip"] -> decompressed(inflate(body, 31), body, "gzip", notes)
      # Meant to be zlib, but some servers send raw deflate.
      "deflate" -> decompressed(with(:error <- inflate(body, 15), do: inflate(body, -15)), body, "deflate", notes)
      "zstd" -> decompressed(unzstd(body), body, "zstd", notes)
      other -> {body, notes ++ ["#{other} compressed, which is not decoded here"]}
    end
  end

  defp decompressed({:ok, decoded, true}, _body, name, notes), do: {decoded, notes ++ ["#{name} decompressed"]}

  defp decompressed({:ok, decoded, false}, _body, name, notes),
    do: {decoded, notes ++ ["#{name} decompressed as far as it goes"]}

  defp decompressed(:error, body, name, notes), do: {body, notes ++ ["#{name} compressed, but it would not decompress"]}

  # Inflates what there is, which may be a cut-off stream, up to a limit
  # so that a small body cannot unpack into an enormous one.
  defp inflate(body, window_bits) do
    z = :zlib.open()

    try do
      :ok = :zlib.inflateInit(z, window_bits)
      {decoded, within_limit?} = inflate_more(z, :zlib.safeInflate(z, body), [], 0)
      {:ok, IO.iodata_to_binary(decoded), within_limit? and ended?(z)}
    catch
      :error, _reason -> :error
    after
      :zlib.close(z)
    end
  end

  # `finished` only means the input has been used up; whether that was
  # the end of the stream is what inflateEnd tells.
  defp inflate_more(_z, {:finished, output}, acc, _total), do: {[acc | output], true}

  defp inflate_more(z, {:continue, output}, acc, total) do
    case IO.iodata_length(output) do
      0 -> {acc, true}
      length when total + length > @decoded_limit -> {[acc | output], false}
      length -> inflate_more(z, :zlib.safeInflate(z, []), [acc | output], total + length)
    end
  end

  defp ended?(z) do
    :zlib.inflateEnd(z)
    true
  catch
    :error, _reason -> false
  end

  defp unzstd(body) do
    case :zstd.decompress(body) do
      decoded when is_list(decoded) or is_binary(decoded) -> {:ok, decoded |> IO.iodata_to_binary() |> cap(), true}
      _error -> :error
    end
  catch
    _kind, _reason -> :error
  end

  defp cap(binary) when byte_size(binary) > @decoded_limit, do: binary_part(binary, 0, @decoded_limit)
  defp cap(binary), do: binary

  # A body cut off at the limit can end in part of a character, which
  # does not make it binary.
  defp text?(body) do
    not String.contains?(body, <<0>>) and
      case :unicode.characters_to_binary(body) do
        {:error, _valid, _rest} -> false
        _text_or_incomplete -> true
      end
  end

  defp pretty(content_type, text) do
    with true <- is_binary(content_type) and String.contains?(content_type, "json"),
         {:ok, value} <- Jason.decode(text, objects: :ordered_objects) do
      Jason.encode!(value, pretty: true)
    else
      _not_json -> text
    end
  end
end
