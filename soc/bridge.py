"""Thread-sicherer Brückenkanal zwischen Worker-Thread und WebSocket-Clients."""
from __future__ import annotations

import asyncio
import json
from collections import deque

_loop: asyncio.AbstractEventLoop | None = None
_subscribers: set[asyncio.Queue] = set()
_recent: deque = deque(maxlen=80)


def bind(loop: asyncio.AbstractEventLoop):
    global _loop
    _loop = loop


def subscribe() -> asyncio.Queue:
    queue: asyncio.Queue = asyncio.Queue(maxsize=100)
    _subscribers.add(queue)
    for item in list(_recent)[-20:]:
        try:
            queue.put_nowait(item)
        except asyncio.QueueFull:
            break
    return queue


def unsubscribe(queue: asyncio.Queue):
    _subscribers.discard(queue)


def publish_sync(message: dict):
    _recent.append(message)
    if not _loop or not _subscribers:
        return
    for queue in list(_subscribers):
        try:
            _loop.call_soon_threadsafe(_put, queue, message)
        except RuntimeError:
            pass


def _put(queue: asyncio.Queue, message: dict):
    try:
        queue.put_nowait(message)
    except asyncio.QueueFull:
        try:
            queue.get_nowait()
            queue.put_nowait(message)
        except asyncio.QueueEmpty:
            pass


def recent() -> list[dict]:
    return list(_recent)


def bound() -> bool:
    """True, sobald der Worker die Brücke an den Event-Loop gebunden hat."""
    return _loop is not None


def subscriber_count() -> int:
    return len(_subscribers)
