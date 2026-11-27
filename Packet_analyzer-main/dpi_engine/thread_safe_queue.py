"""Bounded thread-safe queue with clean shutdown and draining support."""

from __future__ import annotations

import threading
from collections import deque
from typing import Generic, Optional, TypeVar

T = TypeVar("T")


class ThreadSafeQueue(Generic[T]):
    """Producer-consumer bounded queue safe for multiple threads."""

    def __init__(self, max_size: int = 10000) -> None:
        self._queue: deque[T] = deque()
        self._max_size = max_size
        self._shutdown = False
        self._lock = threading.Lock()
        self._not_empty = threading.Condition(self._lock)
        self._not_full = threading.Condition(self._lock)

    def push(self, item: T) -> None:
        """Push an item to the queue, blocking if full unless shut down."""
        with self._not_full:
            while len(self._queue) >= self._max_size and not self._shutdown:
                self._not_full.wait()
            if self._shutdown:
                return
            self._queue.append(item)
            self._not_empty.notify()

    def try_push(self, item: T) -> bool:
        """Push an item without blocking; return False if full or shut down."""
        with self._lock:
            if len(self._queue) >= self._max_size or self._shutdown:
                return False
            self._queue.append(item)
            self._not_empty.notify()
            return True

    def pop(self) -> Optional[T]:
        """Pop an item, blocking until available or shut down and empty."""
        with self._not_empty:
            while not self._queue and not self._shutdown:
                self._not_empty.wait()
            if not self._queue:
                return None
            item = self._queue.popleft()
            self._not_full.notify()
            return item

    def pop_with_timeout(self, timeout_sec: float = 0.1) -> Optional[T]:
        """Pop an item waiting up to timeout_sec; still drains queued items after shutdown."""
        with self._not_empty:
            if not self._queue and not self._shutdown:
                self._not_empty.wait(timeout=timeout_sec)
            if not self._queue:
                return None
            item = self._queue.popleft()
            self._not_full.notify()
            return item

    def empty(self) -> bool:
        with self._lock:
            return len(self._queue) == 0

    def size(self) -> int:
        with self._lock:
            return len(self._queue)

    def shutdown(self) -> None:
        """Mark the queue as shut down and wake all waiting producers/consumers."""
        with self._lock:
            self._shutdown = True
            self._not_empty.notify_all()
            self._not_full.notify_all()

    @property
    def is_shutdown(self) -> bool:
        with self._lock:
            return self._shutdown
