"""Wave G M533: Multi-Language Async and Concurrency Target Hazard Ranker.

Pure stdlib, 100% offline, ReDoS-safe linear scanning.
"""

from dataclasses import dataclass, field


@dataclass
class ConcurrencyProfile:
    """Structured result of concurrency-hazard scoring."""

    language: str
    score: float
    lock_count: int
    async_entrypoints: int
    shared_state_hits: int
    channel_or_spawn_hits: int
    tags: list[str] = field(default_factory=list)

    def to_dict(self):
        """Return a JSON-safe snapshot of the profile."""
        return {
            "language": self.language,
            "score": self.score,
            "lock_count": self.lock_count,
            "async_entrypoints": self.async_entrypoints,
            "shared_state_hits": self.shared_state_hits,
            "channel_or_spawn_hits": self.channel_or_spawn_hits,
            "tags": list(self.tags),
        }


_LOCK_TOKENS = (
    "Mutex", "RwLock", "pthread_mutex", "std::mutex", "sync.Mutex",
    "sync.RWMutex", "threading.Lock", "asyncio.Lock", "synchronized",
    "ReentrantLock", "NSLock", "Atomic",
)

_ASYNC_TOKENS = (
    "async fn", "async def", "async function", "suspend fun",
    "async ->", "await ",
)

_SHARED_TOKENS = (
    "Arc<", "RefCell", "UnsafeCell", "static mut", "global ",
    "volatile", "OnceLock", "lazy_static", "chan ", "Broadcast",
    "mpsc::",
)

_SPAWN_TOKENS = (
    "tokio::spawn", "std::thread::spawn", "go func", "threading.Thread",
    "asyncio.create_task", "select!", "Promise.race", "CancellationToken",
    "Task {",
)

_MAX_INPUT = 200_000


def _scan(source, tokens):
    """Count non-overlapping occurrences of any token (linear scan)."""
    total = 0
    for token in tokens:
        total += source.count(token)
    return total


def score_concurrency_hazards(source, language="rust"):
    """Score concurrency hazards in multi-language source text.

    Never raises on malformed, empty, or lone-surrogate input.
    """
    try:
        if source is None:
            source = ""
        if len(source) > _MAX_INPUT:
            source = source[:_MAX_INPUT]
        # Reject lone surrogates so they cannot propagate into output.
        source.encode("utf-8", "strict")
    except (UnicodeEncodeError, UnicodeDecodeError, ValueError):
        return ConcurrencyProfile(
            language=language or "rust",
            score=0.0,
            lock_count=0,
            async_entrypoints=0,
            shared_state_hits=0,
            channel_or_spawn_hits=0,
            tags=[],
        ).to_dict() if False else ConcurrencyProfile(
            language=language or "rust",
            score=0.0,
            lock_count=0,
            async_entrypoints=0,
            shared_state_hits=0,
            channel_or_spawn_hits=0,
            tags=[],
        )

    lock_count = _scan(source, _LOCK_TOKENS)
    async_entrypoints = _scan(source, _ASYNC_TOKENS)
    shared_state_hits = _scan(source, _SHARED_TOKENS)
    channel_or_spawn_hits = _scan(source, _SPAWN_TOKENS)

    tags = []
    if lock_count > 0 and (async_entrypoints > 0 or channel_or_spawn_hits > 0):
        tags.append("lock_plus_async_hazard")

    # Weighted hazard sum, normalized into 0.0..100.0.
    raw = (
        lock_count * 6.0
        + async_entrypoints * 4.0
        + shared_state_hits * 5.0
        + channel_or_spawn_hits * 5.0
    )
    if tags:
        raw += 10.0

    score = min(100.0, raw)

    return ConcurrencyProfile(
        language=language or "rust",
        score=round(float(score), 4),
        lock_count=lock_count,
        async_entrypoints=async_entrypoints,
        shared_state_hits=shared_state_hits,
        channel_or_spawn_hits=channel_or_spawn_hits,
        tags=tags,
    )