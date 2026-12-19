"""The tenant's front Caddyfile: one stable listener that proxies to the live colour.

The front listens on the claim's spare port (port+3) and proxies to the colour that is live on
the loopback address. The swap step rewrites the upstream by rendering this text again; the edge
reads the front port once and never changes it.

This module is pure. It does no I/O: it turns two ports and a listen address into the text of a
Caddyfile, and refuses any input that could not name a working front.
"""

from __future__ import annotations

import ipaddress

PORT_MIN = 1
PORT_MAX = 65535

# The live colour runs on the app host itself, so the front reaches it on the loopback address.
UPSTREAM_HOST = "127.0.0.1"


class FrontCaddyError(ValueError):
    """An input from which no front Caddyfile can be rendered."""


class PortOutOfRangeError(FrontCaddyError):
    """A port argument is not a TCP port."""

    def __init__(self, name: str) -> None:
        super().__init__(f"{name} must be a TCP port from {PORT_MIN} to {PORT_MAX}")


class SamePortError(FrontCaddyError):
    """The front and the live colour would share one port."""

    def __init__(self) -> None:
        super().__init__("front_port and live_port must differ")


class ListenAddressError(FrontCaddyError):
    """The listen argument is not an IPv4 address."""

    def __init__(self, listen: str) -> None:
        super().__init__(f"listen must be an IPv4 address, got {listen!r}")


def _port(name: str, value: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise PortOutOfRangeError(name)
    if not PORT_MIN <= value <= PORT_MAX:
        raise PortOutOfRangeError(name)
    return value


def render_front_caddyfile(front_port: int, live_port: int, listen: str) -> str:
    """Return the Caddyfile text for a front on `listen`:`front_port`, proxying to `live_port`.

    The site address names no host, and a bind directive names the listen address.

    The site is plain HTTP: TLS is the edge's job, and the front sits behind it on the private
    network. The front and the live colour must be different ports, or the front would proxy to
    itself.

    Raises:
        PortOutOfRangeError: a port is not a TCP port.
        SamePortError: the front and the live port are equal.
        ListenAddressError: `listen` is not an IPv4 address.
    """
    front = _port("front_port", front_port)
    live = _port("live_port", live_port)
    if front == live:
        raise SamePortError()
    try:
        address = ipaddress.IPv4Address(listen)
    except ValueError as error:
        raise ListenAddressError(listen) from error
    # A host-agnostic site address with a bind: the listener binds `listen`, and the site matches
    # every Host header, so the edge's forwarded requests reach the live colour.
    return f"http://:{front} {{\n\tbind {address}\n\treverse_proxy {UPSTREAM_HOST}:{live}\n}}\n"
