"""Shared chain error type (kept separate so the relayer and both backends can import it)."""


class ChainError(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason
