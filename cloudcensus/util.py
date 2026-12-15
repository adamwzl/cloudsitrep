"""Small helpers shared by collectors."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Iterable, Iterator

from botocore.exceptions import ClientError


def paginate(client, operation: str, result_key: str, **kwargs) -> Iterator[Any]:
    """Yield items from every page of a paginated (or single-page) API call."""
    if client.can_paginate(operation):
        for page in client.get_paginator(operation).paginate(**kwargs):
            yield from page.get(result_key, [])
        return
    # No SDK paginator for this call: follow NextToken by hand, so results are never
    # silently cut to the first page (e.g. ssm:ListInventoryEntries returns 50 at most).
    call = getattr(client, operation)
    token = None
    for _ in range(100000):  # hard stop against a service that never ends the token chain
        resp = call(**kwargs, **({"NextToken": token} if token else {}))
        yield from resp.get(result_key, [])
        token = resp.get("NextToken")
        if not token:
            return


def tag_dict(tags: Iterable[dict] | dict | None) -> dict[str, str]:
    if not tags:
        return {}
    if isinstance(tags, dict):
        return dict(tags)
    return {t.get("Key", t.get("key", "")): t.get("Value", t.get("value", "")) for t in tags}


def tags_str(tags) -> str:
    return "; ".join(f"{k}={v}" for k, v in sorted(tag_dict(tags).items()))


def name_tag(tags) -> str:
    return tag_dict(tags).get("Name", "")


def error_code(exc: Exception) -> str:
    if isinstance(exc, ClientError):
        return exc.response.get("Error", {}).get("Code", "ClientError")
    return type(exc).__name__


def try_call(func, *args, default: Any = None, **kwargs) -> Any:
    """Call an API for an optional detail; return ``default`` (or the error code) on failure."""
    try:
        return func(*args, **kwargs)
    except ClientError as exc:
        return default if default is not None else f"<{error_code(exc)}>"


def days_since(dt: datetime | str | None) -> int | None:
    if not dt:
        return None
    if isinstance(dt, str):
        try:
            dt = datetime.fromisoformat(dt.replace("Z", "+00:00"))
        except ValueError:
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return (datetime.now(timezone.utc) - dt).days


def days_until(dt: datetime | None) -> int | None:
    d = days_since(dt)
    return None if d is None else -d


def join(items: Iterable[Any] | None, sep: str = ", ") -> str:
    return sep.join(str(i) for i in items if i not in (None, "")) if items else ""
