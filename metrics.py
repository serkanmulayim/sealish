"""Per-turn metrics from plugin hooks (no core change): ``post_api_request`` per model call,
``post_llm_call`` once at the end of the turn. Hooks run inside the turn, so the chat id comes from
the bound session variables."""

import logging
import threading
import time
from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Optional

from gateway.session_context import get_session_env

logger = logging.getLogger(__name__)

PLATFORM = "sealish"  # platform name registered by this plugin


@dataclass
class TurnMetrics:
    """Numbers shown under one reply (sent as a ``metrics`` payload)."""

    reply_to: str = ""  # inbound message id this turn answers
    turn_seconds: Optional[float] = None  # inbound received → turn finished
    ttft_seconds: Optional[float] = None  # first model call: request → first streamed chunk
    context_tokens: int = 0  # prompt tokens of the LAST model call (current context size)
    context_length: Optional[int] = None  # model context window
    output_tokens: int = 0  # generated tokens, summed over the turn's model calls
    reasoning_tokens: int = 0  # reasoning tokens, summed
    input_tokens: int = 0  # uncached input tokens, summed
    cache_read_tokens: int = 0  # cached input tokens, summed
    api_calls: int = 0  # model calls in the turn
    model: str = ""  # model that answered
    _started: float = field(default_factory=time.monotonic, repr=False)  # first call seen

    def payload(self) -> dict[str, Any]:
        """Wire payload (spec §3, type ``metrics``)."""
        data = {k: v for k, v in asdict(self).items() if not k.startswith("_")}
        return {"type": "metrics", **data}


class MetricsCollector:
    """Aggregates hook calls per chat and hands the finished turn to a sink."""

    def __init__(self) -> None:
        self._turns: dict[str, TurnMetrics] = {}  # chat_id → metrics of the running turn
        self._lock = threading.Lock()  # hooks may fire from agent worker threads
        self._sink: Optional[Callable[[str, TurnMetrics], None]] = None  # receives finished turns

    def set_sink(self, sink: Optional[Callable[[str, TurnMetrics], None]]) -> None:
        """Where finished turns go (the adapter routes them to the right connection)."""
        self._sink = sink

    @staticmethod
    def _chat_id(platform: Any) -> str:
        """Chat id of the current turn if it belongs to this platform."""
        if str(platform or get_session_env("HERMES_SESSION_PLATFORM", "")).lower() != PLATFORM:
            return ""
        return get_session_env("HERMES_SESSION_CHAT_ID", "")

    def on_api_request(self, **kw: Any) -> None:
        """``post_api_request`` hook: fold one model call into the running turn."""
        chat_id = self._chat_id(kw.get("platform"))
        if not chat_id:
            return
        usage = kw.get("usage") or {}
        with self._lock:
            turn = self._turns.setdefault(chat_id, TurnMetrics())
            if turn.api_calls == 0 and kw.get("first_chunk_at") and kw.get("started_at"):
                turn.ttft_seconds = round(kw["first_chunk_at"] - kw["started_at"], 3)
            turn.api_calls += 1
            turn.context_tokens = int(usage.get("prompt_tokens") or 0)
            turn.context_length = kw.get("context_length") or turn.context_length
            turn.output_tokens += int(usage.get("output_tokens") or 0)
            turn.reasoning_tokens += int(usage.get("reasoning_tokens") or 0)
            turn.input_tokens += int(usage.get("input_tokens") or 0)
            turn.cache_read_tokens += int(usage.get("cache_read_tokens") or 0)
            turn.model = str(kw.get("response_model") or kw.get("model") or turn.model)

    def on_llm_call(self, **kw: Any) -> None:
        """``post_llm_call`` hook: the turn is done; emit its metrics."""
        chat_id = self._chat_id(kw.get("platform"))
        if not chat_id:
            return
        with self._lock:
            turn = self._turns.pop(chat_id, None)
        if turn and self._sink:
            try:
                self._sink(chat_id, turn)
            except Exception:
                logger.warning("sealish: metrics sink failed", exc_info=True)


collector = MetricsCollector()  # one per process; hooks are registered once per plugin load
