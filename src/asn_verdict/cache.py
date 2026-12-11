"""Daily on-disk cache for the public range lists.

Only lists that their publishers put out for anyone to download are cached
here (Apple's relay egress list, cloud providers' own IP range files).
PeeringDB data is never written to disk.
"""

import os
import tempfile
import time
from pathlib import Path

from . import net

MAX_AGE = 24 * 3600


def default_dir():
    override = os.environ.get("ASN_VERDICT_CACHE")
    if override:
        return Path(override)
    base = os.environ.get("XDG_CACHE_HOME") or os.path.join(Path.home(), ".cache")
    return Path(base) / "asn-verdict"


def fetch_text(name, url, validate, cache_dir=None, max_age=MAX_AGE, fetch=None, now=None):
    """Return (text, note) for url, using cache file `name` when it is fresh.

    validate(text) must return True for a usable download; an unusable one
    raises SourceError and is not cached. If the download fails and a stale
    copy exists, the stale copy is used and the note says so.
    """
    fetch = fetch or net.get
    now = time.time() if now is None else now
    path = Path(cache_dir or default_dir()) / name
    age = now - path.stat().st_mtime if path.exists() else None
    if age is not None and age < max_age:
        return path.read_text(), f"cached, {_hours(age)} old"
    try:
        text = fetch(url).decode("utf-8", errors="replace")
        if not validate(text):
            raise net.SourceError(f"download from {url} did not look like a range list")
    except net.SourceError as exc:
        if age is not None:
            return path.read_text(), f"download failed ({exc}); using cached copy {_hours(age)} old"
        raise
    _write_atomic(path, text)
    return text, "downloaded fresh"


def _write_atomic(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".dl-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w") as handle:
            handle.write(text)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def _hours(seconds):
    return f"{seconds / 3600:.1f}h"
