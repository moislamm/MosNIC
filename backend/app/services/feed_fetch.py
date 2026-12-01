"""RSS feed fetching for dashboard feed widgets (1.13.0, brief §4.7).

The feed is fetched by the SERVER, not the browser: one controlled
path with SSRF guards (D13). Guards, all required:

- only http/https; no userinfo in the URL; port 80 or 443 only;
- the hostname is resolved server-side and EVERY resolved IP must be
  a public address (reuses scope.classify_ip — the same ranges the
  scan scope validation blocks); a hostname that fails to resolve
  is a 400; redirects (max 3) are re-validated the same way;
- 5 s total timeout, 1 MB response cap;
- parsing is stdlib only (urllib + ElementTree), RSS 2.0 + Atom 1.0;
  titles/links/dates only; descriptions are plain text (HTML
  stripped, ≤ 500 chars) and are rendered as text, never HTML;
  links must be http/https or they are dropped from the item.

`resolver` / `opener` are injectable so tests can stub DNS and HTTP
without touching the real network: resolver(name) -> [ip strings],
opener(request, timeout) -> a response object with .read(n) and
.status (raising _FeedRedirect on a redirect when redirects are
disabled — the default opener below raises it via a handler).
"""
from __future__ import annotations

import html
import ipaddress
import re
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

from .scope import classify_ip

MAX_FEED_BYTES = 1_048_576  # 1 MB
FEED_TIMEOUT_SECONDS = 5.0
MAX_REDIRECTS = 3
MAX_DESCRIPTION_CHARS = 500
USER_AGENT = "MosNIC/1.13 (dashboard RSS widget)"


class FeedError(ValueError):
    """A feed problem, phrased for the user (the API turns it into a
    400 for a bad URL, a 502 for a fetch failure)."""
    def __init__(self, message: str, *, fetch_failed: bool = False):
        super().__init__(message)
        self.fetch_failed = fetch_failed


class _FeedRedirect(Exception):
    def __init__(self, location: str):
        super().__init__(location)
        self.location = location


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Raise instead of following: the caller re-validates each
    redirect target before following it (§4.7)."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise _FeedRedirect(newurl)


def default_resolver(hostname: str) -> list[str]:
    """Resolve a hostname via the system resolver (getaddrinfo).
    Raises socket.gaierror when it does not resolve."""
    infos = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
    ips: list[str] = []
    for _fam, _t, _p, _c, sockaddr in infos:
        if sockaddr[0] not in ips:
            ips.append(sockaddr[0])
    if not ips:
        raise socket.gaierror(f"Name or service not known: {hostname}")
    return ips


def default_opener(request, timeout: float):
    opener = urllib.request.build_opener(_NoRedirectHandler())
    return opener.open(request, timeout=timeout)


def _check_public(hostname: str, resolver) -> None:
    """Every resolved IP for `hostname` must be public, else 400.
    A literal IP is judged directly (no DNS lookup)."""
    try:
        ips = [str(ipaddress.ip_address(hostname))]
    except ValueError:
        try:
            ips = resolver(hostname)
        except Exception:
            raise FeedError(
                f"Could not resolve {hostname!r} — check the feed address")
    for ip_str in ips:
        try:
            ip = ipaddress.ip_address(ip_str)
        except ValueError:
            raise FeedError(f"Could not resolve {hostname!r} — check the feed address")
        if classify_ip(ip) != "public":
            raise FeedError(
                "That address is on a private network — feeds must be "
                "public web addresses")


def validate_feed_url(url: str, resolver=None) -> urllib.parse.ParseResult:
    """Validate one feed URL (§4.7 SSRF guards). Returns the parsed
    URL. Raises FeedError (a ValueError) with a plain-language
    message on any failure."""
    raw = str(url or "").strip()
    if not raw:
        raise FeedError("A feed URL is required")
    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme.lower() not in ("http", "https"):
        raise FeedError("Feed URLs must start with http:// or https://")
    if parsed.username or parsed.password:
        raise FeedError("Feed URLs must not contain a username or password")
    if not parsed.hostname:
        raise FeedError("Feed URL must have a hostname")
    port = None
    try:
        port = parsed.port
    except ValueError:
        raise FeedError("Feed URL has an invalid port")
    if port is None:
        port = 443 if parsed.scheme.lower() == "https" else 80
    if port not in (80, 443):
        raise FeedError(
            "Feed URLs must use port 80 or 443 — feeds must be public "
            "web addresses")
    _check_public(parsed.hostname, resolver or default_resolver)
    return parsed


def _strip_html(text: str) -> str:
    """Plain text from feed HTML: strip tags, unescape entities,
    collapse whitespace."""
    if not text:
        return ""
    no_tags = re.sub(r"<[^>]*>", "", text)
    return re.sub(r"\s+", " ", html.unescape(no_tags)).strip()


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].lower()


def _child_text(elem, *names: str) -> str | None:
    for child in elem:
        if _local(child.tag) in names and child.text:
            return child.text.strip()
    return None


def _item_link(elem) -> str | None:
    """RSS <link> text, or Atom <link rel=alternate|None href>.
    Only http/https links survive (§4.7)."""
    for child in elem:
        if _local(child.tag) != "link":
            continue
        href = (child.get("href") or "").strip() or (child.text or "").strip()
        if href and href.lower().startswith(("http://", "https://")):
            return href
    return None


def parse_feed(data: bytes) -> tuple[str | None, list[dict]]:
    """Parse RSS 2.0 / Atom 1.0 bytes -> (site_title, items).
    Items are {title, link, published, description} — plain text
    only, descriptions ≤ 500 chars. Raises FeedError on bad XML or
    an unrecognised feed."""
    try:
        root = ET.fromstring(data)
    except ET.ParseError:
        raise FeedError("That address did not return a readable feed "
                        "(RSS or Atom)", fetch_failed=True)
    name = _local(root.tag)
    items: list[dict] = []
    site_title: str | None = None
    if name == "rss":
        channel = next((c for c in root if _local(c.tag) == "channel"), None)
        if channel is None:
            raise FeedError("That address did not return a readable feed "
                            "(RSS or Atom)", fetch_failed=True)
        site_title = _child_text(channel, "title")
        entries = [c for c in channel if _local(c.tag) == "item"]
    elif name == "feed":
        site_title = _child_text(root, "title")
        entries = [c for c in root if _local(c.tag) == "entry"]
    else:
        raise FeedError("That address did not return a readable feed "
                        "(RSS or Atom)", fetch_failed=True)
    for entry in entries:
        title = _strip_html(_child_text(entry, "title") or "")
        published = (_child_text(entry, "pubdate", "published", "updated")
                     or None)
        description = _strip_html(
            _child_text(entry, "description", "summary", "content") or "")
        if len(description) > MAX_DESCRIPTION_CHARS:
            description = description[:MAX_DESCRIPTION_CHARS].rstrip() + "…"
        items.append({
            "title": title or "(no title)",
            "link": _item_link(entry),
            "published": published,
            "description": description,
        })
    return site_title, items


def fetch_feed(url: str, *, resolver=None, opener=None,
               timeout: float = FEED_TIMEOUT_SECONDS,
               max_bytes: int = MAX_FEED_BYTES) -> tuple[str | None, list[dict]]:
    """Fetch + parse one feed URL, following at most MAX_REDIRECTS
    redirects, each re-validated (§4.7). Raises FeedError: a bad URL
    is a 400-style error (fetch_failed=False); a network/parse
    failure is fetch_failed=True (the endpoint serves a stale cache
    or a 502). Total time is capped at `timeout` seconds."""
    resolve = resolver or default_resolver
    open_url = opener or default_opener
    deadline = time.monotonic() + timeout
    current = str(url or "").strip()
    for _hop in range(MAX_REDIRECTS + 1):
        parsed = validate_feed_url(current, resolve)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise FeedError("The feed took too long to respond (over 5 seconds)",
                            fetch_failed=True)
        request = urllib.request.Request(
            urllib.parse.urlunparse(parsed),
            headers={"User-Agent": USER_AGENT, "Accept": "application/rss+xml, application/atom+xml, application/xml, text/xml"})
        try:
            resp = open_url(request, timeout=remaining)
        except _FeedRedirect as redir:
            location = urllib.parse.urljoin(current, redir.location)
            current = location
            continue
        except urllib.error.HTTPError as e:
            raise FeedError(
                f"The feed returned HTTP {e.code} — check the address",
                fetch_failed=True)
        except Exception as e:  # timeouts, DNS at fetch time, refused
            raise FeedError(
                f"Could not reach the feed ({e}) — check the address",
                fetch_failed=True)
        try:
            if getattr(resp, "status", 200) not in (200,):
                raise FeedError(
                    f"The feed returned HTTP {getattr(resp, 'status', '?')} — "
                    f"check the address", fetch_failed=True)
            chunks: list[bytes] = []
            total = 0
            while True:
                if time.monotonic() > deadline:
                    raise FeedError(
                        "The feed took too long to respond (over 5 seconds)",
                        fetch_failed=True)
                chunk = resp.read(min(65536, max_bytes + 1 - total))
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise FeedError(
                        "The feed is larger than the 1 MB limit",
                        fetch_failed=True)
                chunks.append(chunk)
            data = b"".join(chunks)
        finally:
            try:
                resp.close()
            except Exception:
                pass
        return parse_feed(data)
    raise FeedError("The feed redirected too many times (over 3)",
                    fetch_failed=True)
