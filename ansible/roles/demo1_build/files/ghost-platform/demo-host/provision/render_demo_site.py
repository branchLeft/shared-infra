#!/usr/bin/env python3
"""Render the whole demo Caddyfile: every occupied slot's gated block under one
wildcard site.

Usage: render_demo_site.py --base DOMAIN --site SLOT=EDGE_JSON [--site ...]
                           --trial-form URL
                           (--dns-directive DIRECTIVE | --tls DIRECTIVE)
                           [--out FILE] [--gate-env-out FILE]
       render_demo_site.py --print-upload-guard   (the theme and upload refusals, alone)
       render_demo_site.py --front-door --base DOMAIN --slots SLOT[,SLOT...] --policy EDGE_JSON
                           --trial-form URL
                           (--dns-directive DIRECTIVE | --tls DIRECTIVE) [--out FILE]

`EDGE_JSON` is the JSON of render-core's `EdgeSiteBlock` (the shape of
`render-core/test/golden/demo.edge.json`). Exactly one TLS source is
required: `--dns-directive` is the production one (a DNS-01 wildcard
certificate); `--tls` is for the local-CA proof only. See
render_demo_site.md for what the block guarantees and why each directive
sits where it does.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from typing import Any, Mapping, NamedTuple, Sequence

import render_demo_edge as rde
from render_slot_sudoers import SLOT_NAMES

# The gate service (services/demo-gate) listens here, reachable from this
# edge only (the host firewall opens 80 and 443 and nothing else). The edge
# shares the host network namespace, so it dials the gate from its own
# address: that one address is what the gate must trust (render_gate_environment).
GATE_PORT = 8080
GATE_UPSTREAM = f"{rde.DEMO_EDGE_ADDR}:{GATE_PORT}"
GATE_VERIFY_URI = "/__gate/verify"
GATE_LOGIN_PATH = "/__gate/login"
# Signing in from the portal: where it starts, and where the portal's link is opened.
GATE_START_PATH = "/__gate/start"
GATE_ENTER_PATH = "/__gate/enter"
# The gate's one font, served with no passphrase so the pages a visitor sees before
# any login carry the house face.
GATE_FONT_PATH = "/__gate/jost.woff2"
GATE_OWN_PATHS = (GATE_LOGIN_PATH, GATE_START_PATH, GATE_ENTER_PATH, GATE_FONT_PATH)

# The stranger's start page is a redirect to the trial form, whose address the
# renderer takes from configuration (--trial-form). It is the one route the gate
# is not asked about, and only for GET and HEAD.
LANDING_PATH = "/start"
TRIAL_FORM_URL_PATTERN = re.compile(r"https://[a-z0-9.-]+(?:/[A-Za-z0-9._~/%-]*)?(?:\?[A-Za-z0-9._~=&%-]*)?\Z")

# The federation surface: ActivityPub's actor and inbox prefix, WebFinger and
# NodeInfo. A demo never has federation (render-core refuses an `on` demo), so
# the demo host refuses these paths for every slot, before the gate.
FEDERATION_PATHS = ("/.ghost/activitypub*", "/.well-known/webfinger*", "/.well-known/nodeinfo*")

# Why the members-import refusal is not one literal path: render_demo_site.md.
MEMBERS_UPLOAD_PATH = "/ghost/api/admin/members/upload/"
# Caddy's `path` matcher cleans and unescapes, and is case-insensitive; a `*`
# spans any segment(s), so an unknown version prefix is still caught (it only
# ever over-refuses a POST, which is the safe direction).
MEMBERS_UPLOAD_PATH_GLOBS = (
    "/ghost/api/admin/members/upload",
    "/ghost/api/admin/members/upload/",
    "/ghost/api/*/admin/members/upload",
    "/ghost/api/*/admin/members/upload/",
)
MEMBERS_UPLOAD_PATH_REGEXP = r"(?i)^/ghost/api/(?:(?:v[0-9]+|canary)/)?admin/members/upload/?$"
# Theme upload and install are refused on the demo edge as on the tenant edge
# (shared-infra PR 1717 uses this same list, in the same order): a theme reaches
# Ghost only through a route we run. Same matching rules as the members import.
THEME_INSTALL_PATH_GLOBS = (
    "/ghost/api/admin/themes/upload",
    "/ghost/api/admin/themes/upload/",
    "/ghost/api/admin/themes/install",
    "/ghost/api/admin/themes/install/",
    "/ghost/api/*/admin/themes/upload",
    "/ghost/api/*/admin/themes/upload/",
    "/ghost/api/*/admin/themes/install",
    "/ghost/api/*/admin/themes/install/",
)

# Ghost Admin API addresses the demo edge refuses, one row each:
# (name, methods, path). The path is the route below /ghost/api/admin, as the
# Ghost route file writes it; `*` stands for any text in one id segment. Each
# row refuses those methods on that path, whatever its letter case, its version
# prefix (/ghost/api/<v>/admin) and a trailing slash. Why a demo must never reach
# these, and why some listed pairs are not Ghost routes, is in render_demo_site.md.
class AdminRefusal(NamedTuple):
    name: str
    methods: tuple[str, ...]
    path: str


ADMIN_API_ROOT = "/ghost/api/admin"
ADMIN_API_VERSIONED_ROOT = "/ghost/api/*/admin"

DEMO_ADMIN_REFUSALS: tuple[AdminRefusal, ...] = (
    # Upload, export and whole-site content: the demo's content is the demo's own. The names
    # rendered as comments are read raw by the server's judge, so none may hold the word import.
    AdminRefusal("db-content", ("GET", "POST"), "/db"),
    AdminRefusal("posts-csv-upload", ("POST",), "/posts/upload"),
    AdminRefusal("routes-file-upload", ("POST",), "/settings/routes/yaml"),
    AdminRefusal("redirects-file-upload", ("POST",), "/redirects/upload"),
    # Custom integrations, with the API keys they mint.
    AdminRefusal("integrations", ("POST", "PUT", "DELETE"), "/integrations"),
    AdminRefusal("integration", ("POST", "PUT", "DELETE"), "/integrations/*"),
    AdminRefusal("integration-api-key-refresh", ("POST",), "/integrations/*/api_key/*/refresh"),
    # Webhooks: each one sends the demo's content to an address a visitor chose.
    AdminRefusal("webhooks", ("POST", "PUT", "DELETE"), "/webhooks"),
    AdminRefusal("webhook", ("POST", "PUT", "DELETE"), "/webhooks/*"),
    # Ghost fetches an outside address into the site.
    AdminRefusal("db-media-inline", ("POST",), "/db/media/inline"),
    # Destructive or outward: a visitor could wipe the demo, back it up, or send a message.
    AdminRefusal("db-delete-all", ("DELETE",), "/db"),
    AdminRefusal("db-backup", ("POST",), "/db/backup"),
    AdminRefusal("exports", ("POST", "GET"), "/exports"),
    AdminRefusal("exports-download", ("POST", "GET"), "/exports/download"),
    AdminRefusal("slack-test", ("POST",), "/slack/test"),
    AdminRefusal("members-stripe-connect", ("GET",), "/members/stripe_connect"),
)

def admin_refusal_globs(path: str) -> tuple[str, ...]:
    """The Caddy `path` globs for one row: with and without a trailing slash,
    under the plain admin root and under any version prefix. Caddy's `path`
    matches the whole path, so `/integrations-foo` is not `/integrations`."""
    return tuple(
        f"{root}{base}"
        for root in (ADMIN_API_ROOT, ADMIN_API_VERSIONED_ROOT)
        for base in (path, f"{path}/")
    )


def admin_refusal_regexp(path: str) -> str:
    """The `path_regexp` for one row, over the path as received, anchored at
    both ends. Its version prefix is v<digits> or canary, as Ghost's own
    legacy-path matcher accepts; the glob above covers any other."""
    body = ".*".join(re.escape(part) for part in path.split("*"))
    return r"(?i)^/ghost/api/(?:(?:v[0-9]+|canary)/)?admin" + body + "/?$"


def admin_refused_methods(refusal: AdminRefusal) -> tuple[str, ...]:
    """The methods one row refuses: those it lists, and HEAD wherever it lists
    GET, because Ghost answers a HEAD with the GET route's handler."""
    extra = ("HEAD",) if "GET" in refusal.methods else ()
    return refusal.methods + extra


def render_admin_refusals() -> list[str]:
    """One matcher pair per row of DEMO_ADMIN_REFUSALS, each followed by a 403,
    indented for the slot's `route` block. A refused request is answered here,
    after forward_auth and before the slot's upstream, so Ghost never sees it."""
    lines = ["\t\t\t# Ghost Admin API addresses the demo never serves (DEMO_ADMIN_REFUSALS)."]
    for index, refusal in enumerate(DEMO_ADMIN_REFUSALS, start=1):
        methods = " ".join(admin_refused_methods(refusal))
        lines += [
            f"\t\t\t# {refusal.name}",
            f"\t\t\t@adminRefusal{index}ByPath {{",
            f"\t\t\t\tmethod {methods}",
            f"\t\t\t\tpath {' '.join(admin_refusal_globs(refusal.path))}",
            "\t\t\t}",
            f"\t\t\t@adminRefusal{index}ByPattern {{",
            f"\t\t\t\tmethod {methods}",
            f"\t\t\t\tpath_regexp {admin_refusal_regexp(refusal.path)}",
            "\t\t\t}",
            f"\t\t\trespond @adminRefusal{index}ByPath 403",
            f"\t\t\trespond @adminRefusal{index}ByPattern 403",
        ]
    return lines


# Why uploads of active content are refused, not served as a download:
# render_demo_site.md. Ghost serves what a tenant uploads from the tenant's
# own origin under these three prefixes (render-core's STATIC_FILE_URL_PREFIX),
# so a `.js` there satisfies `script-src 'self'`.
UPLOAD_PATH_PREFIXES = ("/content/files/", "/content/images/", "/content/media/")
ACTIVE_CONTENT_EXTENSIONS = (
    "js", "mjs", "cjs",
    "html", "htm", "shtml", "xhtml", "xht",
    "xml", "xsl", "xslt",
    "css",
    "svg", "svgz",
    "kml", "gpx",
)
# Matched against the path as received: any depth below a prefix, any case,
# any run of slashes. The glob matcher in render_upload_guard covers what
# Caddy cleans (`.` and `..` segments, escapes) that this one does not.
UPLOAD_ACTIVE_PATH_REGEXP = (
    r"(?i)^/+content/+(?:files|images|media)/.*\.(?:" + "|".join(ACTIVE_CONTENT_EXTENSIONS) + r")/*$"
)

# A picture typed into a site as a `data:` address never reaches the storage
# adapter, so nothing checks it. Two controls close that without touching Ghost:
# a write that carries one is refused here, and a public page's policy forbids
# the browser to draw one. See render_demo_site.md, "Why a data: picture is
# refused twice".
_GAP = r"(?:[\t\n\r]|\\+[tnr]|&(?:tab|newline);|&#0*(?:9|10|13);?|&#x0*(?:9|a|d);?)"


def _spelt(character: str, name: str = "") -> str:
    """`character` as a browser reads it: itself, an HTML reference, or a CSS
    escape, whose backslash JSON has doubled."""
    codes = sorted({ord(character.lower()), ord(character.upper())})
    decimal = "|".join(str(code) for code in codes)
    hexadecimal = "|".join(f"{code:x}" for code in codes)
    named = f"|&{name};" if name else ""
    return (rf"(?:{character}|&#0*(?:{decimal});?|&#x0*(?:{hexadecimal});?"
            rf"|\\+0*(?:{hexadecimal})[ \t]?{named})")


def _data_picture_regexp() -> str:
    """A `data:` address in a body: the scheme in any spelling, then a media
    type, or nothing, up to the `;` or `,` that every such address has. The
    word "data:" in prose has no such ending and passes."""
    scheme = f"{_GAP}*".join([*(_spelt(letter) for letter in "data"), _spelt(":", "colon")])
    media = rf"(?:[a-z0-9.+-]|{_GAP})*"
    end = r"(?:[;,]|&(?:#|semi;|comma;))"
    return (rf"(?i){scheme}{_GAP}*"
            rf"(?:{end}|{media}(?:\\*/|&sol;){media}[ ]*{end}|[^\"'<>]{{0,200}};[ ]*base64[ ]*,)")


DATA_PICTURE_REGEXP = _data_picture_regexp()
# A printable character written as a JSON \u escape, at the body's own level or
# inside the document Ghost stores as text. JSON.stringify never writes one, so
# only a hand-made body has it. Four backslashes are a typed one, and pass.
JSON_ESCAPED_ASCII_REGEXP = r"(?i)(?:^|[^\\])(?:\\\\\\\\)*\\{1,3}u00[2-7][0-9a-f]"
# One upload form and nothing else. Caddy joins repeated headers with a comma and
# Ghost reads the first, so a value with a comma is not trusted to be an upload.
MULTIPART_REGEXP = r"(?i)^\s*multipart/form-data\s*;[^,]*$"
UTF8_CHARSET_REGEXP = r'(?i)^[^;,]+;\s*charset="?utf-8"?\s*$'
PUBLIC_PICTURE_POLICY = "img-src 'self' https:"
# The cost of matching grows with the text, and every demo shares this one edge.
WRITTEN_BODY_LIMIT = "2MiB"

NOINDEX = "noindex, nofollow"

HOSTNAME_PATTERN = re.compile(r"\A[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+\Z")
BODY_SIZE_PATTERN = re.compile(r"\A[0-9]{1,6}(KiB|MiB|GiB|KB|MB|GB)?\Z")
# The largest upload a demo takes at its own edge, for every slot: 10 MiB (the
# owner's "10 MB", in binary units). A descriptor's smaller limit is kept.
DEMO_BODY_LIMIT = "10MiB"
_BODY_UNIT_BYTES = {"": 1, "KB": 10**3, "MB": 10**6, "GB": 10**9,
                    "KiB": 2**10, "MiB": 2**20, "GiB": 2**30}
# Characters a header value may carry into a quoted Caddyfile string.
CSP_FORBIDDEN = re.compile(r'["\\\r\n{}`]')
# The wildcard covers one label, so the base and each slot host are one dot apart.
BASE_PATTERN = re.compile(r"\A([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?\Z")
# Local-CA proofs pass `tls internal`. Anything with a newline or brace is
# not one directive.
TLS_PATTERN = re.compile(r"\Atls [A-Za-z0-9 ./_:-]+\Z")
# The production source: one DNS-challenge provider and exactly one argument,
# a single placeholder, so the token is read at run time and never sits in
# the Caddyfile. A literal token, the block form, a relative path, a newline
# or a second directive never match.
DNS_DIRECTIVE_PATTERN = re.compile(
    r"\Adns [a-z][a-z0-9_]* \{(?:env\.[A-Za-z_][A-Za-z0-9_]*|file\.(?P<path>(?:/[A-Za-z0-9._-]+)+))\}\Z"
)


class InvalidEdgeBlock(ValueError):
    """Raised for an edge block this renderer refuses to turn into config."""


class InvalidBaseDomain(InvalidEdgeBlock):
    """Raised for a wildcard base that is not a plain lower-case domain."""


class HostOutsideWildcard(InvalidEdgeBlock):
    """Raised for a slot host that is not exactly one label below the base."""


class InvalidTlsSource(InvalidEdgeBlock):
    """Raised unless exactly one valid TLS source is given."""


class InvalidDnsDirective(InvalidTlsSource):
    """Raised for a DNS-challenge directive that is not one placeholder argument."""


def _require(condition: bool, message: str, error: type[InvalidEdgeBlock] = InvalidEdgeBlock) -> None:
    if not condition:
        raise error(message)


def validate_base(base: str) -> None:
    """Raises InvalidBaseDomain unless `base` is a plain lower-case domain of
    at least two labels, with a non-numeric last one."""
    _require(BASE_PATTERN.match(base) is not None,
             f"base {base!r} is not a plain lower-case domain", InvalidBaseDomain)


class InvalidTrialFormUrl(InvalidEdgeBlock):
    """Raised unless the trial form's address is a plain https URL."""


def validate_trial_form_url(trial_form_url: str | None) -> str:
    """The trial form's address, as the start redirect's target. Raises
    InvalidTrialFormUrl for anything but a plain https URL: the target is written
    into the Caddyfile, so a space, quote or brace is refused."""
    _require(isinstance(trial_form_url, str) and TRIAL_FORM_URL_PATTERN.match(trial_form_url) is not None,
             f"the trial form's address {trial_form_url!r} is not a plain https URL", InvalidTrialFormUrl)
    return str(trial_form_url)


def _slot_host(edge: Mapping[str, Any], base: str) -> str:
    """The slot's hostname. Raises InvalidEdgeBlock for one that is not a
    plain lower-case hostname or for an edge carrying an admitted hostname,
    and HostOutsideWildcard unless it is exactly one label below `base`."""
    host = edge.get("displayHostname")
    _require(isinstance(host, str) and HOSTNAME_PATTERN.match(host) is not None,
             f"displayHostname {host!r} is not a plain lower-case hostname")
    _require(edge.get("admittedHostname") is None,
             "a demo must never carry an admitted hostname (no per-name certificate)")
    _label, _dot, parent = host.partition(".")
    _require(parent == base, f"hostname {host!r} is not exactly one label below {base!r}",
             HostOutsideWildcard)
    return host


def render_upload_guard() -> list[str]:
    """The refusal of an uploaded file that a browser could run, as lines
    indented for the slot's `route`. Two overlapping matchers, both followed
    by a 403: Caddy's cleaning, case-insensitive `path` (a nested `route`
    makes the prefix and the extension an AND, since two `path` lines in one
    matcher are an OR), and a `path_regexp` over the path as received. Every
    method is refused: a script tag is a GET, but nothing legitimate PUTs
    here either."""
    prefixes = " ".join(f"{prefix}*" for prefix in UPLOAD_PATH_PREFIXES)
    extensions = " ".join(f"*.{extension}" for extension in ACTIVE_CONTENT_EXTENSIONS)
    return [
        "\t\t\t@uploadsByPath {",
        f"\t\t\t\tpath {prefixes}",
        "\t\t\t}",
        "\t\t\troute @uploadsByPath {",
        "\t\t\t\t@activeUploadByPath {",
        f"\t\t\t\t\tpath {extensions}",
        "\t\t\t\t}",
        "\t\t\t\trespond @activeUploadByPath 403",
        "\t\t\t}",
        "\t\t\t@activeUploadByPattern {",
        f"\t\t\t\tpath_regexp {UPLOAD_ACTIVE_PATH_REGEXP}",
        "\t\t\t}",
        "\t\t\trespond @activeUploadByPattern 403",
    ]


def render_data_picture_refusal() -> list[str]:
    """The refusal of a write that carries a `data:` picture, three tabs deep.
    An upload form is left to the storage adapter, which checks its bytes. Any
    other body must be readable here as Ghost will read it, so a compressed one
    and one in another character set are refused before the text is matched."""
    return [
        "\t\t\troute @writtenBody {",
        "\t\t\t\t@compressedBody header Content-Encoding *",
        "\t\t\t\trespond @compressedBody 415",
        "\t\t\t\t@otherCharset {",
        "\t\t\t\t\tvars_regexp {http.request.header.Content-Type} `(?i)charset`",
        f"\t\t\t\t\tnot vars_regexp {{http.request.header.Content-Type}} `{UTF8_CHARSET_REGEXP}`",
        "\t\t\t\t}",
        "\t\t\t\trespond @otherCharset 415",
        f"\t\t\t\t@escapedText vars_regexp {{http.request.body}} `{JSON_ESCAPED_ASCII_REGEXP}`",
        "\t\t\t\trespond @escapedText 422",
        f"\t\t\t\t@dataPicture vars_regexp {{http.request.body}} `{DATA_PICTURE_REGEXP}`",
        "\t\t\t\trespond @dataPicture 422",
        "\t\t\t\t# Reading the body used it up: forward_auth passes on a copy of the request,",
        "\t\t\t\t# so the text just matched is put back for the slot, byte for byte.",
        "\t\t\t\trequest_body {",
        "\t\t\t\t\tset {http.request.body}",
        "\t\t\t\t}",
        "\t\t\t}",
    ]


def render_federation_refusal() -> list[str]:
    """The refusal of every federation path, indented one tab for the slot's
    body. It answers 404 before the gate, so an anonymous visitor and a
    signed-in one get the same answer, and no route reaches a service."""
    return [
        "\t# A demo never exposes federation (ActivityPub, WebFinger, NodeInfo): every",
        "\t# such path is refused here, before the gate, for every slot.",
        f"\t@federationPaths path {' '.join(FEDERATION_PATHS)}",
        "\thandle @federationPaths {",
        "\t\trespond 404",
        "\t}",
    ]


def body_limit_bytes(size: str) -> int:
    """The byte count of a Caddy size that BODY_SIZE_PATTERN has accepted."""
    digits = re.match(r"[0-9]+", size)
    assert digits is not None
    return int(digits.group(0)) * _BODY_UNIT_BYTES[size[digits.end():]]


def render_slot_body(slot: str, edge: Mapping[str, Any], trial_form_url: str) -> list[str]:
    """One slot's gated directives, indented one tab. Every path goes through
    `forward_auth`; the only routes that do not are the gate's own paths: the
    login and arrival forms, which carry a body and are the gate's to answer,
    and the public font, which needs no session."""
    rde._validate_slot_name(slot)
    return [
        *render_policy(edge),
        "",
        "\troute {",
        *routing_lines(slot, trial_form_url),
        "\t}",
    ]


def render_policy(edge: Mapping[str, Any]) -> list[str]:
    """The policy every site shares, indented one tab: the gate kind, the
    upload limit and the response headers. Read only from the edge's policy
    fields, so the front door and each per-slot block render the same text."""
    gate = edge.get("gate") or {}
    _require(gate.get("kind") == "passphrase",
             "every demo is gated: a gate kind other than passphrase is a rendering mistake")
    max_size = edge.get("requestBodyMaxSize")
    _require(isinstance(max_size, str) and BODY_SIZE_PATTERN.match(max_size) is not None,
             f"requestBodyMaxSize {max_size!r} is not a Caddy size")
    _require(body_limit_bytes(max_size) > 0,
             f"requestBodyMaxSize {max_size!r} is zero, which Caddy reads as no limit")
    if body_limit_bytes(max_size) > body_limit_bytes(DEMO_BODY_LIMIT):
        max_size = DEMO_BODY_LIMIT
    csp = edge.get("contentSecurityPolicy")
    _require(isinstance(csp, str) and csp != "" and CSP_FORBIDDEN.search(csp) is None,
             "contentSecurityPolicy is empty or carries a character that escapes a quoted header")
    mode = edge.get("contentSecurityPolicyMode")
    _require(mode in ("enforcing", "report-only"), f"contentSecurityPolicyMode {mode!r} unknown")
    csp_header = "Content-Security-Policy" if mode == "enforcing" else "Content-Security-Policy-Report-Only"

    return [
        "\t# A second policy, enforced whatever the mode of the rendered one: on every",
        "\t# page but the admin's, the browser draws no data: picture.",
        "\t@publicPages not path /ghost /ghost/*",
        "\theader @publicPages {",
        f'\t\t+Content-Security-Policy "{PUBLIC_PICTURE_POLICY}"',
        "\t\tdefer",
        "\t}",
        "\theader {",
        f'\t\t>X-Robots-Tag "{NOINDEX}"',
        '\t\t>X-Content-Type-Options "nosniff"',
        f'\t\t>{csp_header} "{csp}"',
        "\t}",
        f"\trequest_body {{",
        f"\t\tmax_size {max_size}",
        "\t}",
        "\t# Every write that is not an upload form. Its text is matched whole after the",
        "\t# gate (render_data_picture_refusal), so it has a smaller limit than an upload.",
        "\t@writtenBody {",
        "\t\tnot method GET HEAD OPTIONS",
        f"\t\tnot vars_regexp {{http.request.header.Content-Type}} `{MULTIPART_REGEXP}`",
        "\t}",
        "\trequest_body @writtenBody {",
        f"\t\tmax_size {WRITTEN_BODY_LIMIT}",
        "\t}",
    ]


def render_landing(trial_form_url: str) -> list[str]:
    """The start route, one tab deep for the slot's `route` block: a 302 to the
    trial form. It is the one route the gate is not asked about, and only for GET
    and HEAD: a visitor with no cookie is redirected, and nothing else is served
    ahead of the gate. Raises InvalidTrialFormUrl for a bad address."""
    validate_trial_form_url(trial_form_url)
    return [
        "\t# The stranger's start page: a redirect to the trial form. It is the one route",
        "\t# the gate is not asked about; every other path, the gate's own included, is.",
        "\t@landing {",
        "\t\tmethod GET HEAD",
        f"\t\tpath {LANDING_PATH}",
        "\t}",
        "\thandle @landing {",
        f"\t\tredir {trial_form_url} 302",
        "\t}",
        "",
    ]


def routing_lines(slot: str, trial_form_url: str) -> list[str]:
    """The slot's routing, in the order Caddy must run it, one tab deep. One
    `route` block keeps the written order: Caddy otherwise runs a directive
    by its own order, so a `respond` written before the catch-all can sit
    behind it (the reviewed 502). The federation refusal and the gate's own
    route come before the catch-all."""
    return [
        *render_federation_refusal(),
        "",
        *render_landing(trial_form_url),
        *render_gate_own(),
        "\t# Everything else, /ghost/ and /ghost/api/admin/ included, is asked of",
        "\t# the gate first. `route` fixes the order: auth, then the upload",
        "\t# refusal, then the slot.",
        "\thandle {",
        "\t\troute {",
        f"\t\t\tforward_auth {GATE_UPSTREAM} {{",
        f"\t\t\t\turi {GATE_VERIFY_URI}",
        "\t\t\t}",
        *render_refusals(),
        f"\t\t\timport {rde.snippet_name(slot)}",
        "\t\t}",
        "\t}",
    ]


def render_gate_own() -> list[str]:
    """The gate's own paths, one tab deep: the login and arrival forms (bodies
    forward_auth does not forward) and the public font. The gate answers these,
    never forward_auth. Ends with a blank line."""
    return [
        "\t# The login form and the arrival link's form carry a body, which forward_auth does",
        "\t# not forward, and neither can hold a session yet: both are the gate's to answer.",
        "\t# The font is public, so a visitor with no passphrase still gets it from the gate.",
        f"\t@gateOwn path {' '.join(GATE_OWN_PATHS)}",
        "\thandle @gateOwn {",
        f"\t\treverse_proxy {GATE_UPSTREAM}",
        "\t}",
        "",
    ]


def render_theme_install_refusal() -> list[str]:
    """The refusal of Ghost's admin theme upload and install, indented for the
    slot's `route`. It is part of the edge's refusals, so the proof imports it
    with the upload guard: a hostile theme must never reach Ghost by either route."""
    return [
        "\t\t\t@themeInstall {",
        "\t\t\t\tmethod POST",
        f"\t\t\t\tpath {' '.join(THEME_INSTALL_PATH_GLOBS)}",
        "\t\t\t}",
        "\t\t\trespond @themeInstall 403",
    ]


def render_refusals() -> list[str]:
    """The refusals that follow the gate, three tabs deep: the members import,
    theme install and upload, the Admin API addresses the demo never serves,
    a write that carries a `data:` picture (415 or 422), and the uploaded
    active-content guard. Each answers only after the gate has let the visitor
    through, so a visitor with no cookie gets 401."""
    return [
        "\t\t\t@membersImportByPath {",
        "\t\t\t\tmethod POST",
        f"\t\t\t\tpath {' '.join(MEMBERS_UPLOAD_PATH_GLOBS)}",
        "\t\t\t}",
        "\t\t\t@membersImportByPattern {",
        "\t\t\t\tmethod POST",
        f"\t\t\t\tpath_regexp {MEMBERS_UPLOAD_PATH_REGEXP}",
        "\t\t\t}",
        "\t\t\trespond @membersImportByPath 403",
        "\t\t\trespond @membersImportByPattern 403",
        *render_theme_install_refusal(),
        *render_admin_refusals(),
        *render_data_picture_refusal(),
        *render_upload_guard(),
    ]


def render_slot_handle(slot: str, edge: Mapping[str, Any], base: str, trial_form_url: str) -> list[str]:
    """One slot's host matcher and the `handle` that carries its gated body.
    Raises what `_slot_host` and `render_slot_body` raise."""
    rde._validate_slot_name(slot)
    host = _slot_host(edge, base)
    body = render_slot_body(slot, edge, trial_form_url)
    return [
        f"\t@slot{slot} host {host}",
        f"\thandle @slot{slot} {{",
        *(f"\t{line}" if line else line for line in body),
        "\t}",
    ]


# Caddy takes the challenge record as published once the first of the zone's name
# servers has it, and asks for validation at once. The certificate authority may ask
# another that does not have it yet. This wait comes before Caddy's own check.
DNS_PROPAGATION_DELAY = "2m"


def _checked_dns_directive(directive: str) -> str:
    """Raises InvalidDnsDirective unless `directive` is one provider with one
    placeholder argument. The message never echoes it: a refused one may be a
    literal token."""
    match = DNS_DIRECTIVE_PATTERN.match(directive)
    if match is None:
        raise InvalidDnsDirective(
            "the DNS directive is not one provider with one {file.<absolute path>} or {env.NAME} argument")
    path = match.group("path")
    if path is not None and {".", ".."} & set(path.split("/")):
        raise InvalidDnsDirective("the DNS directive's file path has a . or .. segment")
    return directive


def render_tls_lines(tls: str | None, dns_directive: str | None) -> list[str]:
    """The wildcard site's TLS lines. There is no default: exactly one source
    is required. Raises InvalidTlsSource for none or both, or for a `tls`
    line that is not a single tls directive; InvalidDnsDirective for what
    `_checked_dns_directive` refuses."""
    if dns_directive is None:
        if tls is None:
            raise InvalidTlsSource(
                "no TLS source given: pass a DNS directive, or a tls line for the local-CA proof (there is no default)")
        _require(TLS_PATTERN.match(tls) is not None,
                 f"tls directive {tls!r} is not a single tls directive", InvalidTlsSource)
        return [f"\t{tls}"]
    if tls is not None:
        raise InvalidTlsSource("two TLS sources given: pass a DNS directive or a tls line, not both")
    return [
        "\ttls {",
        f"\t\t{_checked_dns_directive(dns_directive)}",
        f"\t\tpropagation_delay {DNS_PROPAGATION_DELAY}",
        "\t}",
    ]


def _render_slot_handles(base: str, sites: Sequence[tuple[str, Mapping[str, Any]]], trial_form_url: str) -> list[str]:
    seen_hosts: set[str] = set()
    seen_slots: set[str] = set()
    lines: list[str] = []
    for slot, edge in sites:
        _require(slot in SLOT_NAMES, f"slot {slot!r} is not in the slot table")
        _require(slot not in seen_slots, f"slot {slot} appears twice")
        seen_slots.add(slot)
        handle = render_slot_handle(slot, edge, base, trial_form_url)
        host = edge["displayHostname"]
        _require(host not in seen_hosts, f"host {host!r} appears twice")
        seen_hosts.add(host)
        lines += [*handle, ""]
    return lines


def render_error_headers() -> list[str]:
    """The site-level `handle_errors` block. A colour snippet's 503 (no healthy
    upstream) is an error Caddy writes past the slot's own `header` block, so
    the nosniff set there never reaches it. This block sits at the site level:
    Caddy refuses `handle_errors` nested inside an imported snippet."""
    return [
        "\thandle_errors {",
        "\t\theader {",
        '\t\t\t>X-Content-Type-Options "nosniff"',
        "\t\t}",
        "\t}",
    ]


def render_caddyfile(
    base: str,
    sites: Sequence[tuple[str, Mapping[str, Any]]],
    tls: str | None = None,
    dns_directive: str | None = None,
    *,
    trial_form_url: str,
) -> str:
    """The whole demo Caddyfile: global options and every slot's upstream
    snippet (render_demo_edge) once, then one `*.<base>` site whose
    host-matched handle carries each occupied slot's gated block. A name that
    matches no slot is aborted, so the wildcard answers nothing else. The
    site's error responses carry nosniff too (`render_error_headers`).

    Raises InvalidBaseDomain, InvalidTlsSource, InvalidDnsDirective,
    HostOutsideWildcard, or InvalidEdgeBlock for a bad slot, host or edge."""
    validate_base(base)
    validate_trial_form_url(trial_form_url)
    tls_lines = render_tls_lines(tls, dns_directive)
    lines = [
        f"*.{base} {{",
        *tls_lines,
        *_render_slot_handles(base, sites, trial_form_url),
        *render_error_headers(),
        "\thandle {",
        "\t\tabort",
        "\t}",
        "}",
    ]
    return rde.render() + "\n" + "\n".join(lines) + "\n"


# The front door: one static site for every trial, rendered from a slot list
# and a policy, never from a name. The gate maps the visitor's host to a slot
# and answers 200 with that slot in this header; Caddy takes the header only
# from that answer and proxies to the slot's upstream.
FRONT_DOOR_SLOT_HEADER = "X-Demo-Slot"


class InvalidFrontDoor(InvalidEdgeBlock):
    """Raised for a front-door slot list the renderer refuses."""


def parse_front_door_slots(text: str) -> list[str]:
    """`--slots` as a list: comma-separated, with nothing for an empty text."""
    if text == "":
        return []
    return text.split(",")


def validate_front_door_slots(slots: Sequence[str]) -> list[str]:
    """Raises InvalidFrontDoor for a slot outside the slot table (SLOT_NAMES, the
    broker's own seven) or a slot given twice. An empty list is allowed: it is
    the front door before any slot is listed, and it refuses every trial request
    (render_front_door_caddyfile). A missing list is the command line's refusal."""
    for slot in slots:
        _require(slot in SLOT_NAMES, f"slot {slot!r} is not in the slot table", InvalidFrontDoor)
    _require(len(set(slots)) == len(slots), "the front door's slot list names a slot twice", InvalidFrontDoor)
    return list(slots)


def _indent(lines: Sequence[str]) -> list[str]:
    return [f"\t{line}" if line else line for line in lines]


def render_front_door_slot_routes(slots: Sequence[str]) -> list[str]:
    """One match per listed slot on the header the gate set, then a catch-all
    403. The catch-all is what refuses a request with no header, a header the
    gate did not send, and a slot not in the list. Four tabs deep."""
    lines: list[str] = []
    if not slots:
        lines.append("\t\t\t\t# No slot is listed: a trial request is refused here, and the gate is not asked.")
    for slot in slots:
        lines += [
            f"\t\t\t\t@frontSlot{slot} header {FRONT_DOOR_SLOT_HEADER} {slot}",
            f"\t\t\t\thandle @frontSlot{slot} {{",
            f"\t\t\t\t\timport {rde.snippet_name(slot)}",
            "\t\t\t\t}",
        ]
    lines += ["\t\t\t\thandle {", "\t\t\t\t\trespond 403", "\t\t\t\t}"]
    return lines


def render_front_door_caddyfile(
    base: str,
    slots: Sequence[str],
    policy: Mapping[str, Any],
    tls: str | None = None,
    dns_directive: str | None = None,
    *,
    trial_form_url: str,
) -> str:
    """The static front door: one `*.<base>` site with no host matcher. Every
    request passes the policy, the federation refusal and the gate's own paths
    as the per-slot site does; the rest is `forward_auth`, which names the
    slot. Caddy strips the visitor's `X-Demo-Slot` (both spellings: hyphen and
    underscore) before the gate sees the request, copies the header from the
    gate's 200 only, and routes that slot alone. The upload and admin
    refusals run after the gate, as before. The site carries no `abort`: a
    name the gate does not know is the gate's to answer.

    `policy` is any edge JSON of the release: only its policy fields are read
    (gate kind, requestBodyMaxSize, contentSecurityPolicy and its mode), and the
    same validation as a per-slot block applies. Raises InvalidBaseDomain,
    InvalidTlsSource, InvalidDnsDirective, InvalidFrontDoor, or InvalidEdgeBlock."""
    validate_base(base)
    slot_list = validate_front_door_slots(slots)
    tls_lines = render_tls_lines(tls, dns_directive)
    # With no slot listed the gate is not asked about a trial request at all:
    # the route is the refusal alone, so no header from anyone can name a slot.
    gated_lines = [] if not slot_list else [
        "\t\t\t\t# The visitor's own slot header is removed before the gate sees the request:",
        "\t\t\t\t# only the gate's 200 can name a slot. Both spellings are removed.",
        f"\t\t\t\trequest_header -{FRONT_DOOR_SLOT_HEADER}",
        "\t\t\t\trequest_header -X_Demo_Slot",
        f"\t\t\t\tforward_auth {GATE_UPSTREAM} {{",
        f"\t\t\t\t\turi {GATE_VERIFY_URI}",
        f"\t\t\t\t\tcopy_headers {FRONT_DOOR_SLOT_HEADER}",
        "\t\t\t\t}",
        *_indent(render_refusals()),
    ]
    lines = [
        f"*.{base} {{",
        *tls_lines,
        "\troute {",
        *_indent(render_policy(policy)),
        "",
        *_indent(render_federation_refusal()),
        "",
        *_indent(render_landing(trial_form_url)),
        *_indent(render_gate_own()),
        "\t\thandle {",
        "\t\t\troute {",
        *gated_lines,
        *render_front_door_slot_routes(slot_list),
        "\t\t\t}",
        "\t\t}",
        "\t}",
        *render_error_headers(),
        "}",
    ]
    return rde.render(slot_list) + "\n" + "\n".join(lines) + "\n"


def render_gate_environment() -> str:
    """The gate's environment file (`KEY=value` lines, no quoting): where it
    listens and which peer it trusts to forward the visitor's address.

    The trusted list is the edge's own address and nothing wider. Left unset
    the gate keys every attempt on the socket peer, which for every visitor
    request is the edge, so all visitors would share one bucket."""
    return "\n".join([
        "# Generated by render_demo_site.py -- edit the renderer, not this file.",
        f"LISTEN_HOST={rde.DEMO_EDGE_ADDR}",
        f"PORT={GATE_PORT}",
        f"GATE_TRUSTED_PROXIES={rde.DEMO_EDGE_ADDR}",
    ]) + "\n"


def _parse_site(value: str) -> tuple[str, str]:
    slot, separator, edge_json = value.partition("=")
    if not separator or not slot or not edge_json:
        raise argparse.ArgumentTypeError(f"{value!r} is not SLOT=EDGE_JSON")
    return slot, edge_json


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", help="the wildcard's base domain: sites are one label below it")
    parser.add_argument("--site", action="append", type=_parse_site, metavar="SLOT=EDGE_JSON",
                        help="one occupied slot and its edge JSON; repeat for each slot")
    parser.add_argument("--print-upload-guard", action="store_true",
                        help="print only the edge's refusal blocks (theme install, then uploaded files), so a proof imports the rules itself")
    parser.add_argument("--dns-directive", help="the production TLS source: one `dns <provider> {file.<path>}` line")
    parser.add_argument("--tls", help="the local-CA proof's TLS source, e.g. `tls internal`; never for production")
    parser.add_argument("--trial-form", dest="trial_form", metavar="URL",
                        help="the trial form's https address: where /start redirects; required to render")
    parser.add_argument("--out")
    parser.add_argument("--gate-env-out", help="also write the gate's environment file here")
    parser.add_argument("--front-door", action="store_true",
                        help="render the static front door for --slots instead of one site per --site; "
                             "takes --base, --slots and --policy, and its output never names a trial")
    parser.add_argument("--slots", help="--front-door: comma-separated slot numbers, e.g. 0,3")
    parser.add_argument("--policy", help="--front-door: an edge JSON whose policy fields all slots share")
    args = parser.parse_args(argv)
    if args.print_upload_guard:
        sys.stdout.write("\n".join([*render_theme_install_refusal(), *render_upload_guard()]) + "\n")
        return 0
    if args.front_door:
        if args.trial_form is None:
            parser.error("--front-door needs --trial-form")
        if args.site or args.gate_env_out is not None or args.base is None or args.slots is None or args.policy is None:
            parser.error("--front-door takes --base, --slots and --policy, and not --site or --gate-env-out")
        with open(args.policy, encoding="utf-8") as handle:
            policy = json.load(handle)
        _require(isinstance(policy, dict), "the --policy file is not a JSON object")
        content = render_front_door_caddyfile(
            args.base, parse_front_door_slots(args.slots), policy,
            tls=args.tls, dns_directive=args.dns_directive, trial_form_url=args.trial_form)
        if args.out is None:
            sys.stdout.write(content)
        else:
            rde.write_generated_file(args.out, content)
        return 0
    if args.base is None or not args.site:
        parser.error("--base and at least one --site are required")
    if args.trial_form is None:
        parser.error("rendering a site needs --trial-form")
    sites = []
    for slot, edge_json in args.site:
        with open(edge_json, encoding="utf-8") as handle:
            sites.append((slot, json.load(handle)))
    content = render_caddyfile(args.base, sites, tls=args.tls, dns_directive=args.dns_directive,
                               trial_form_url=args.trial_form)
    if args.out is None:
        sys.stdout.write(content)
    else:
        rde.write_generated_file(args.out, content)
    if args.gate_env_out is not None:
        rde.write_generated_file(args.gate_env_out, render_gate_environment())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
