"""Minimal InfluxDB 1.x writer (line protocol over HTTP or a Unix socket)."""

from base64 import b64encode
from typing import Any, Dict, Iterable, Optional

import aiohttp

_MEASUREMENT = str.maketrans({"\\": r"\\", ",": r"\,", " ": r"\ ", "\n": ""})
_KEY = str.maketrans({"\\": r"\\", ",": r"\,", " ": r"\ ", "=": r"\=", "\n": ""})
_STRING = str.maketrans({"\\": r"\\", '"': r"\"", "\n": ""})


def _field(value: Any) -> str:
    if isinstance(value, str):
        return f'"{value.translate(_STRING)}"'
    if isinstance(value, int) and not isinstance(value, bool):
        return f"{value}i"
    return str(value)


def line_protocol(point: Dict[str, Any]) -> str:
    """One point with "measurement", "tags" and "fields" as a line."""
    line = point["measurement"].translate(_MEASUREMENT)
    for key, value in point.get("tags", {}).items():
        value = str(value).translate(_KEY)
        if value:
            line += f",{key.translate(_KEY)}={value}"
    fields = ",".join(
        f"{key.translate(_KEY)}={_field(value)}"
        for key, value in point["fields"].items()
        if value is not None
    )
    return f"{line} {fields}"


class InfluxWriter:
    def __init__(
        self,
        url: str,
        database: str,
        unix_socket: Optional[str] = None,
        username: Optional[str] = None,
        password: Optional[str] = None,
    ):
        self.url = url
        self.database = database
        self.unix_socket = unix_socket
        self.username = username
        self.password = password
        self._session: Optional[aiohttp.ClientSession] = None

    async def write(self, points: Iterable[Dict[str, Any]]):
        # The session has to be created inside the running event loop.
        if self._session is None:
            connector = None
            if self.unix_socket:
                connector = aiohttp.UnixConnector(path=self.unix_socket)
            headers = {}
            if self.username:
                token = b64encode(f"{self.username}:{self.password or ''}".encode())
                headers["Authorization"] = "Basic " + token.decode("ascii")
            self._session = aiohttp.ClientSession(
                connector=connector,
                headers=headers,
                timeout=aiohttp.ClientTimeout(total=30),
            )
        data = "\n".join(map(line_protocol, points)).encode()
        async with self._session.post(
            self.url, params={"db": self.database}, data=data
        ) as resp:
            if resp.status != 204:
                raise RuntimeError(
                    "InfluxDB write failed (%s %s): %s"
                    % (
                        resp.status,
                        resp.reason,
                        resp.headers.get("X-Influxdb-Error", ""),
                    )
                )

    async def close(self):
        if self._session is not None:
            await self._session.close()
