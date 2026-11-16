"""Bounded notification responses and retry-aware, credential-safe failures."""

import re
from deadfall.notify.ssrf import http_client


class DeliveryError(RuntimeError):
    def __init__(self, message, *, permanent=False, retry_after=0):
        super().__init__(safe_error(message))
        self.permanent = permanent
        self.retry_after = max(0, min(3600, int(retry_after or 0)))


def safe_error(message):
    from urllib.parse import urlsplit

    def replace(match):
        try:
            parsed = urlsplit(match[0])
            return f"{parsed.scheme}://{parsed.hostname}/…"
        except ValueError:
            return "(redacted address)"

    return re.sub(r'https?://[^\s"\'<>]+', replace, str(message))[:2000]


async def request(method, url, **kwargs):
    try:
        async with http_client() as client:
            async with client.stream(method, url, **kwargs) as response:
                body = bytearray()
                async for chunk in response.aiter_bytes(chunk_size=4096):
                    body.extend(chunk[: 8192 - len(body)])
                    if len(body) >= 8192:
                        break
                if not 200 <= response.status_code < 300:
                    status = response.status_code
                    raise DeliveryError(
                        f"HTTP {status}: {' '.join(body.decode('utf-8', 'replace').split())[:200]}",
                        permanent=status < 500 and status not in (408, 429),
                        retry_after=response.headers.get("retry-after", "0")
                        if response.headers.get("retry-after", "0").isdigit()
                        else 0,
                    )
                import httpx

                return httpx.Response(response.status_code, headers=response.headers, content=bytes(body))
    except DeliveryError:
        raise
    except (ValueError, TypeError) as exc:
        raise DeliveryError(str(exc), permanent=True) from exc
    except Exception as exc:
        raise DeliveryError(f"notification transport failed: {type(exc).__name__}") from exc
