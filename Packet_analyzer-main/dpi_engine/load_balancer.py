"""Load Balancer worker threads and manager using consistent 5-tuple hashing."""

from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import Optional

from .thread_safe_queue import ThreadSafeQueue
from .types import FiveTuple, PacketJob


@dataclass(slots=True)
class LBStats:
    """Statistics for a single LoadBalancer thread."""

    packets_received: int
    packets_dispatched: int
    per_fp_packets: list[int]


@dataclass(slots=True)
class AggregatedLBStats:
    """Aggregated statistics across all LoadBalancer threads."""

    total_received: int
    total_dispatched: int


class LoadBalancer:
    """Receives packets from reader and routes them to FastPath queues via 5-tuple hash."""

    def __init__(
        self,
        lb_id: int,
        fp_queues: list[ThreadSafeQueue[PacketJob]],
        fp_start_id: int,
        queue_size: int = 10000,
    ) -> None:
        self.lb_id = lb_id
        self.fp_start_id = fp_start_id
        self._fp_queues = fp_queues
        self._num_fps = len(fp_queues)
        self._input_queue: ThreadSafeQueue[PacketJob] = ThreadSafeQueue(max_size=queue_size)

        self._lock = threading.Lock()
        self._packets_received = 0
        self._packets_dispatched = 0
        self._per_fp_counts = [0] * self._num_fps

        self._running = False
        self._thread: Optional[threading.Thread] = None

    @property
    def input_queue(self) -> ThreadSafeQueue[PacketJob]:
        return self._input_queue

    @property
    def is_running(self) -> bool:
        return self._running

    def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._thread = threading.Thread(
            target=self._run, name=f"LB-{self.lb_id}", daemon=True
        )
        self._thread.start()
        print(
            f"[LB{self.lb_id}] Started (serving FP{self.fp_start_id}"
            f"-FP{self.fp_start_id + self._num_fps - 1})"
        )

    def stop(self) -> None:
        if not self._running and (self._thread is None or not self._thread.is_alive()):
            return
        self._running = False
        self._input_queue.shutdown()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join()
        print(f"[LB{self.lb_id}] Stopped")

    def _run(self) -> None:
        while self._running or not self._input_queue.empty():
            job = self._input_queue.pop_with_timeout(0.05)
            if job is None:
                continue

            fp_index = self._select_fp(job.tuple)
            self._fp_queues[fp_index].push(job)

            with self._lock:
                self._packets_received += 1
                self._packets_dispatched += 1
                self._per_fp_counts[fp_index] += 1

    def _select_fp(self, tuple_: FiveTuple) -> int:
        # Mix upper bits so second-level hash stays independent of LB hash modulo
        h = tuple_.deterministic_hash()
        return ((h >> 16) ^ h) % self._num_fps

    def get_stats(self) -> LBStats:
        with self._lock:
            return LBStats(
                packets_received=self._packets_received,
                packets_dispatched=self._packets_dispatched,
                per_fp_packets=list(self._per_fp_counts),
            )


class LBManager:
    """Creates and manages LoadBalancer threads."""

    def __init__(
        self,
        num_lbs: int,
        fps_per_lb: int,
        fp_queues: list[ThreadSafeQueue[PacketJob]],
        queue_size: int = 10000,
    ) -> None:
        self._fps_per_lb = fps_per_lb
        self._lbs: list[LoadBalancer] = []

        for lb_id in range(num_lbs):
            start = lb_id * fps_per_lb
            lb_fp_queues = fp_queues[start : start + fps_per_lb]
            self._lbs.append(
                LoadBalancer(lb_id, lb_fp_queues, start, queue_size=queue_size)
            )

        print(f"[LBManager] Created {num_lbs} load balancers, {fps_per_lb} FPs each")

    @property
    def num_lbs(self) -> int:
        return len(self._lbs)

    def start_all(self) -> None:
        for lb in self._lbs:
            lb.start()

    def stop_all(self) -> None:
        for lb in self._lbs:
            lb.stop()

    def get_lb(self, lb_id: int) -> LoadBalancer:
        return self._lbs[lb_id]

    def get_lb_for_packet(self, tuple_: FiveTuple) -> LoadBalancer:
        lb_index = tuple_.deterministic_hash() % len(self._lbs)
        return self._lbs[lb_index]

    def get_aggregated_stats(self) -> AggregatedLBStats:
        total_rx = 0
        total_tx = 0
        for lb in self._lbs:
            st = lb.get_stats()
            total_rx += st.packets_received
            total_tx += st.packets_dispatched
        return AggregatedLBStats(total_received=total_rx, total_dispatched=total_tx)
