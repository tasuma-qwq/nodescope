"""Boundaries between private runtime state and browser-visible data."""
from typing import Any


_PRIVATE_KEYS = frozenset({
    "proxy_config",
    "subscription_url",
    "_subscription_url",
    "_proxy_groups",
    "_userinfo",
})


def public_data(value: Any) -> Any:
    """Copy response data while keeping raw proxy configuration server-side."""
    if isinstance(value, dict):
        return {key: public_data(item) for key, item in value.items()
                if key not in _PRIVATE_KEYS}
    if isinstance(value, list):
        return [public_data(item) for item in value]
    return value
