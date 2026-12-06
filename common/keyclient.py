import logging
import ssl
import time

import httpx

from common.securemsg import KEY_LEN

log = logging.getLogger("key-client")


class KeyClient:
    def __init__(self, base_url: str, token: str, ssl_context: ssl.SSLContext, ttl_s: float = 10.0) -> None:
        self.ttl_s = ttl_s
        self.cache: dict[int, tuple[float, bytes | None]] = {}
        self.http = httpx.AsyncClient(
            base_url=base_url,
            headers={"X-Service-Token": token},
            verify=ssl_context,
            timeout=2.0,
        )

    async def get(self, source_id: int) -> bytes | None:
        cached = self.cache.get(source_id)
        now = time.monotonic()
        if cached and cached[0] > now:
            return cached[1]
        try:
            response = await self.http.get(f"/keys/{source_id}")
        except httpx.HTTPError as error:
            log.error("key-service недоступен: %r", error)
            return None
        if response.status_code == 404:
            key = None
        elif response.status_code == 200:
            key = bytes.fromhex(response.json()["key"])
            if len(key) != KEY_LEN:
                log.error("key-service вернул ключ неверной длины для источника %d", source_id)
                return None
        else:
            log.error("key-service ответил %d для источника %d", response.status_code, source_id)
            return None
        self.cache[source_id] = (now + self.ttl_s, key)
        return key

    async def close(self) -> None:
        await self.http.aclose()
