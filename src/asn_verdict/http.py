"""Minimal HTTPS GET helpers on the standard library.

The User-Agent names the tool and its version and nothing else: no contact
address, no repository URL, nothing that identifies the person running it.
"""

import json
import urllib.error
import urllib.request

from . import __version__

USER_AGENT = f"asn-verdict/{__version__}"
DEFAULT_TIMEOUT = 20
DEFAULT_MAX_BYTES = 64 * 1024 * 1024


class SourceError(Exception):
    """A data source could not be reached or returned something unusable."""


def get(url, timeout=DEFAULT_TIMEOUT, max_bytes=DEFAULT_MAX_BYTES):
    """Fetch an https:// URL and return the body as bytes."""
    if not url.startswith("https://"):
        raise ValueError(f"refusing non-https URL: {url}")
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read(max_bytes + 1)
    except urllib.error.HTTPError as exc:
        raise SourceError(f"HTTP {exc.code} from {_host(url)}") from exc
    except (urllib.error.URLError, OSError) as exc:
        raise SourceError(f"could not reach {_host(url)}: {exc}") from exc
    if len(body) > max_bytes:
        raise SourceError(f"response from {_host(url)} exceeded {max_bytes} bytes")
    return body


def get_json(url, timeout=DEFAULT_TIMEOUT):
    body = get(url, timeout=timeout)
    try:
        return json.loads(body)
    except ValueError as exc:
        raise SourceError(f"invalid JSON from {_host(url)}") from exc


def _host(url):
    return url.split("/")[2] if url.count("/") >= 2 else url
