"""Stateful bounded queue operation-sequence fuzz."""

import os

os.environ.setdefault("PYTHONHASHSEED", "0")

import sys

import atheris

with atheris.instrument_imports():
    from collections import deque


class BoundedQueue:
    """FIFO queue that raises when full or empty."""

    def __init__(self, capacity: int) -> None:
        if capacity < 0:
            raise ValueError("capacity must be non-negative")
        self.capacity = capacity
        self._items: deque[int] = deque()

    def push(self, item: int) -> None:
        if len(self._items) >= self.capacity:
            raise IndexError("queue is full")
        self._items.append(item)

    def pop(self) -> int:
        if not self._items:
            raise IndexError("queue is empty")
        return self._items.popleft()

    def peek(self) -> int:
        if not self._items:
            raise IndexError("queue is empty")
        return self._items[0]

    def __len__(self) -> int:
        return len(self._items)


def TestOneInput(data: bytes) -> None:
    fdp = atheris.FuzzedDataProvider(data)
    queue = BoundedQueue(fdp.ConsumeIntInRange(0, 8))
    for _ in range(min(32, fdp.remaining_bytes())):
        op = fdp.ConsumeIntInRange(0, 2)
        try:
            if op == 0:
                queue.push(fdp.ConsumeIntInRange(-1000, 1000))
            elif op == 1:
                queue.pop()
            else:
                queue.peek()
        except (ValueError, IndexError):
            pass
        assert 0 <= len(queue) <= queue.capacity


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput, enable_python_coverage=True)
    atheris.Fuzz()