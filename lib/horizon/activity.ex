defmodule Horizon.Activity do
  @moduledoc """
  A short memory of what each session's guest did on the network.

  The data plane records an entry for every connection it routes, every
  request it relays and every name it refuses to resolve. The newest
  #{500} per session are kept, in memory only: this is for looking over
  an agent's shoulder, not an audit log. Entries are also announced on
  `c:Horizon.Hooks.broadcast/2` as they arrive.

  An entry is a map with `:at`, `:kind` (`:connection`, `:request` or
  `:dns`), `:action` (what was decided, or the response status of a
  request), `:summary`, a line of text, and `:details`, a map of what the
  summary says in parts (for connections: `:kind`, `:host`, `:ip` and
  `:port`; for requests: `:method`, `:url`, `:host`; for lookups: `:host`).
  """

  use GenServer

  @table __MODULE__
  @keep 500

  @type entry :: %{
          id: integer(),
          at: DateTime.t(),
          kind: :connection | :request | :dns,
          action: atom() | integer(),
          summary: String.t(),
          details: map()
        }

  @spec start_link(keyword()) :: GenServer.on_start()
  def start_link(_opts), do: GenServer.start_link(__MODULE__, nil, name: __MODULE__)

  @doc "Records that `session` did something. Never blocks the data plane."
  @spec record(String.t() | nil, :connection | :request | :dns, atom() | integer(), String.t(), map()) :: :ok
  def record(session, kind, action, summary, details \\ %{})
  def record(nil, _kind, _action, _summary, _details), do: :ok

  def record(session, kind, action, summary, details) do
    entry = %{
      id: System.unique_integer([:monotonic, :positive]),
      at: DateTime.utc_now(:second),
      kind: kind,
      action: action,
      summary: summary,
      details: details
    }

    GenServer.cast(__MODULE__, {:record, session, entry})
  end

  @doc "The latest entries for `session`, newest first."
  @spec recent(String.t(), pos_integer()) :: [entry()]
  def recent(session, limit \\ 100) do
    @table
    |> :ets.select_reverse([{{{session, :_}, :"$1"}, [], [:"$1"]}], limit)
    |> case do
      {entries, _continuation} -> entries
      :"$end_of_table" -> []
    end
  end

  @doc "Drops everything remembered about `session`."
  @spec forget(String.t()) :: :ok
  def forget(session), do: GenServer.cast(__MODULE__, {:forget, session})

  @impl true
  def init(nil) do
    :ets.new(@table, [:named_table, :ordered_set, :protected, read_concurrency: true])
    {:ok, %{}}
  end

  @impl true
  def handle_cast({:record, session, entry}, counts) do
    :ets.insert(@table, {{session, entry.id}, entry})
    Horizon.hooks().broadcast({:activity, session}, {:activity, entry})
    count = Map.get(counts, session, 0) + 1

    if count > @keep do
      :ets.delete(@table, :ets.next(@table, {session, 0}))
      {:noreply, Map.put(counts, session, @keep)}
    else
      {:noreply, Map.put(counts, session, count)}
    end
  end

  def handle_cast({:forget, session}, counts) do
    :ets.match_delete(@table, {{session, :_}, :_})
    {:noreply, Map.delete(counts, session)}
  end
end
