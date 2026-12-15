"""Blob storage abstraction — encrypted-at-rest by the caller (asset service encrypts
before put; ciphertext + manifest only ever hit storage)."""
from __future__ import annotations

import threading
from pathlib import Path
from typing import Protocol


class BlobStore(Protocol):
    def put(self, key: str, data: bytes) -> str: ...
    def get(self, ref: str) -> bytes: ...
    def delete(self, ref: str) -> None: ...


class InMemoryBlobStore:
    def __init__(self):
        self._blobs: dict[str, bytes] = {}
        self._lock = threading.Lock()

    def put(self, key: str, data: bytes) -> str:
        with self._lock:
            self._blobs[key] = data
            return key

    def get(self, ref: str) -> bytes:
        return self._blobs[ref]

    def delete(self, ref: str) -> None:
        self._blobs.pop(ref, None)


class LocalFileBlobStore:
    """Files under a directory; ref = relative key. Demo-grade (MinIO swaps in later)."""

    def __init__(self, root: str):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)

    def _path(self, ref: str) -> Path:
        p = (self.root / ref).resolve()
        if not str(p).startswith(str(self.root.resolve())):
            raise ValueError("path escape")
        return p

    def put(self, key: str, data: bytes) -> str:
        p = self._path(key)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        return key

    def get(self, ref: str) -> bytes:
        return self._path(ref).read_bytes()

    def delete(self, ref: str) -> None:
        self._path(ref).unlink(missing_ok=True)
