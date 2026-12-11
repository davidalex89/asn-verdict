"""HTTPS GET on the standard library's http.client.

http.client speaks only HTTP(S), so a URL here can never open a local file,
which urllib's urlopen would do for a file:// URL. Redirects are followed
only to other https:// URLs, at most MAX_REDIRECTS times.

The User-Agent names the tool and its version and nothing else: no contact
address, no repository URL, nothing that identifies the person running it.
"""

import http.client
import json
import ssl
from urllib.parse import urljoin, urlsplit

from . import __version__

USER_AGENT = f"asn-verdict/{__version__}"
DEFAULT_TIMEOUT = 20
DEFAULT_MAX_BYTES = 64 * 1024 * 1024
MAX_REDIRECTS = 3
REDIRECTS = frozenset({301, 302, 303, 307, 308})

# Replaced by tests with a fake.
_connection_class = http.client.HTTPSConnection


class SourceError(Exception):
    """A data source could not be reached or returned something unusable."""


def get(url, timeout=DEFAULT_TIMEOUT, max_bytes=DEFAULT_MAX_BYTES):
    """Fetch an https:// URL and return the body as bytes."""
    for _ in range(MAX_REDIRECTS + 1):
        parts = urlsplit(url)
        if parts.scheme != "https" or not parts.hostname:
            raise SourceError(f"refusing non-https URL: {url}")
        path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        conn = _connection_class(parts.hostname, parts.port or 443, timeout=timeout,
                                 context=ssl.create_default_context())
        try:
            conn.request("GET", path, headers={"User-Agent": USER_AGENT,
                                               "Accept-Encoding": "identity"})
            response = conn.getresponse()
            if response.status in REDIRECTS:
                location = response.getheader("Location")
                response.read()
                if not location:
                    raise SourceError(f"redirect without a Location from {parts.hostname}")
                url = urljoin(url, location)
                continue
            if response.status != 200:
                raise SourceError(f"HTTP {response.status} from {parts.hostname}")
            body = response.read(max_bytes + 1)
        except (OSError, http.client.HTTPException) as exc:
            raise SourceError(f"could not reach {parts.hostname}: {exc}") from exc
        finally:
            conn.close()
        if len(body) > max_bytes:
            raise SourceError(f"response from {parts.hostname} exceeded {max_bytes} bytes")
        return body
    raise SourceError(f"too many redirects fetching {url}")


def get_json(url, timeout=DEFAULT_TIMEOUT):
    body = get(url, timeout=timeout)
    try:
        return json.loads(body)
    except ValueError as exc:
        raise SourceError(f"invalid JSON from {urlsplit(url).hostname}") from exc
