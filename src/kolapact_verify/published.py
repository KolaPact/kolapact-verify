"""The platform keys KolaPact publishes, so an export can't be checked against a key that only the
organisation handing it over vouches for."""

import json
import urllib.error
import urllib.request

from . import __version__

URL = "https://kolapact.com/.well-known/kolapact-keys.json"


class Unavailable(Exception):
    pass


def platform_keys(url: str = URL, timeout: float = 10) -> list[str]:
    request = urllib.request.Request(url, headers={"User-Agent": f"kolapact-verify/{__version__} (+https://github.com/KolaPact/kolapact-verify)"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            document = json.loads(response.read(64 * 1024))
    except (urllib.error.URLError, TimeoutError, ValueError) as e:
        raise Unavailable(str(e)) from e
    keys = document.get("platform_keys") if isinstance(document, dict) else None
    if not isinstance(keys, list) or not all(isinstance(k, str) for k in keys):
        raise Unavailable(f"{url} doesn't list platform keys")
    return [k.lower() for k in keys]
