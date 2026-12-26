from __future__ import annotations


class ConnectorError(Exception):
    """A failure the developer should read. The message never contains a credential."""

    def __init__(self, message: str, status: int | None = None, code: str | None = None):
        super().__init__(message)
        self.status, self.code = status, code  # set when an HTTP error reply was received
