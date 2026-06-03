"""
Public web / OSINT search with a multi-provider fallback chain.

The default deployment uses 100% free providers (DuckDuckGo HTML, DuckDuckGo Lite,
Wikipedia REST). When higher-quality providers are configured via env vars, they
are tried first:

    BRAVE_SEARCH_API_KEY       — Brave Search API   (https://api.search.brave.com)
    TAVILY_API_KEY             — Tavily Search API  (https://tavily.com)
    SERPER_API_KEY             — Serper.dev (Google) (https://serper.dev)

Each provider returns a normalized {title, url, snippet, source} list. The first
provider that returns a non-empty result wins. Providers that fail are recorded
in `providers_tried` so the UI can show which fallbacks ran.
"""
from __future__ import annotations

import asyncio
import html
import logging
import os
from html.parser import HTMLParser
from typing import Any, Awaitable, Callable
from urllib.parse import parse_qs, quote_plus, unquote, urljoin, urlparse

import httpx

log = logging.getLogger(__name__)

DEFAULT_TIMEOUT = 12.0
DEFAULT_LIMIT = 5
MAX_LIMIT = 10

USER_AGENT = "SOC-Explain/1.0 (+https://socexplain.app)"


# ---------------------------------------------------------------------------
# Result shape
# ---------------------------------------------------------------------------

def _empty_result(query: str, error: str | None = None) -> dict[str, Any]:
    return {
        "query": query,
        "provider": None,
        "providers_tried": [],
        "results": [],
        "error": error,
    }


def _normalize_text(value: str) -> str:
    return " ".join(html.unescape(value or "").split())


# ---------------------------------------------------------------------------
# Provider 1 — Brave Search API (paid, optional)
# ---------------------------------------------------------------------------

async def _provider_brave(client: httpx.AsyncClient, query: str, limit: int) -> list[dict[str, str]]:
    api_key = os.getenv("BRAVE_SEARCH_API_KEY", "").strip()
    if not api_key:
        return []

    headers = {
        "Accept": "application/json",
        "X-Subscription-Token": api_key,
    }
    params = {"q": query, "count": min(limit, 20), "safesearch": "moderate"}
    response = await client.get(
        "https://api.search.brave.com/res/v1/web/search",
        headers=headers,
        params=params,
    )
    response.raise_for_status()
    data = response.json()

    results = []
    for item in (data.get("web", {}).get("results") or [])[:limit]:
        results.append(
            {
                "title": _normalize_text(item.get("title", "")),
                "url": item.get("url", ""),
                "snippet": _normalize_text(item.get("description", "")),
                "source": "brave",
            }
        )
    return results


# ---------------------------------------------------------------------------
# Provider 2 — Tavily (paid, optional, AI-tuned)
# ---------------------------------------------------------------------------

async def _provider_tavily(client: httpx.AsyncClient, query: str, limit: int) -> list[dict[str, str]]:
    api_key = os.getenv("TAVILY_API_KEY", "").strip()
    if not api_key:
        return []

    payload = {
        "api_key": api_key,
        "query": query,
        "max_results": min(limit, 10),
        "search_depth": "basic",
        "include_answer": False,
    }
    response = await client.post("https://api.tavily.com/search", json=payload)
    response.raise_for_status()
    data = response.json()

    results = []
    for item in (data.get("results") or [])[:limit]:
        results.append(
            {
                "title": _normalize_text(item.get("title", "")),
                "url": item.get("url", ""),
                "snippet": _normalize_text(item.get("content", "")),
                "source": "tavily",
            }
        )
    return results


# ---------------------------------------------------------------------------
# Provider 3 — Serper.dev (paid, optional, Google-backed)
# ---------------------------------------------------------------------------

async def _provider_serper(client: httpx.AsyncClient, query: str, limit: int) -> list[dict[str, str]]:
    api_key = os.getenv("SERPER_API_KEY", "").strip()
    if not api_key:
        return []

    headers = {"X-API-KEY": api_key, "Content-Type": "application/json"}
    payload = {"q": query, "num": min(limit, 10)}
    response = await client.post(
        "https://google.serper.dev/search", json=payload, headers=headers
    )
    response.raise_for_status()
    data = response.json()

    results = []
    for item in (data.get("organic") or [])[:limit]:
        results.append(
            {
                "title": _normalize_text(item.get("title", "")),
                "url": item.get("link", ""),
                "snippet": _normalize_text(item.get("snippet", "")),
                "source": "serper",
            }
        )
    return results


# ---------------------------------------------------------------------------
# Provider 4 — DuckDuckGo HTML (free, scraped)
# ---------------------------------------------------------------------------

class _DuckDuckGoHTMLParser(HTMLParser):
    """Parser for DuckDuckGo's lightweight HTML results page."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.results: list[dict[str, str]] = []
        self._current: dict[str, str] | None = None
        self._capture_title = False
        self._capture_snippet = False
        self._text_parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr = {k: v or "" for k, v in attrs}
        classes = attr.get("class", "")

        if tag == "a" and "result__a" in classes:
            self._current = {
                "title": "",
                "url": _clean_duckduckgo_url(attr.get("href", "")),
                "snippet": "",
            }
            self._capture_title = True
            self._text_parts = []
            return

        if self._current is not None and "result__snippet" in classes:
            self._capture_snippet = True
            self._text_parts = []

    def handle_data(self, data: str) -> None:
        if self._capture_title or self._capture_snippet:
            text = data.strip()
            if text:
                self._text_parts.append(text)

    def handle_endtag(self, tag: str) -> None:
        if self._capture_title and tag == "a" and self._current is not None:
            self._current["title"] = _normalize_text(" ".join(self._text_parts))
            self._capture_title = False
            self._text_parts = []
            if self._current["title"] and self._current["url"]:
                self.results.append(self._current)
            return

        if self._capture_snippet and tag in {"a", "div"} and self.results:
            self.results[-1]["snippet"] = _normalize_text(" ".join(self._text_parts))
            self._capture_snippet = False
            self._text_parts = []


def _clean_duckduckgo_url(url: str) -> str:
    if not url:
        return ""
    parsed = urlparse(url)
    if parsed.path == "/l/":
        qs = parse_qs(parsed.query)
        if qs.get("uddg"):
            return unquote(qs["uddg"][0])
    return urljoin("https://duckduckgo.com", url)


async def _provider_ddg_html(client: httpx.AsyncClient, query: str, limit: int) -> list[dict[str, str]]:
    response = await client.get(
        "https://duckduckgo.com/html/",
        params={"q": query, "kl": "us-en"},
        headers={"User-Agent": USER_AGENT, "Accept": "text/html"},
    )
    response.raise_for_status()
    response.encoding = "utf-8"

    parser = _DuckDuckGoHTMLParser()
    parser.feed(response.text)

    results, seen = [], set()
    for item in parser.results:
        url = item.get("url", "")
        if not url or url in seen:
            continue
        seen.add(url)
        results.append(
            {
                "title": item.get("title", ""),
                "url": url,
                "snippet": item.get("snippet", ""),
                "source": "duckduckgo",
            }
        )
        if len(results) >= limit:
            break
    return results


# ---------------------------------------------------------------------------
# Provider 5 — DuckDuckGo Lite (alt endpoint, often works when /html blocks)
# ---------------------------------------------------------------------------

class _DuckDuckGoLiteParser(HTMLParser):
    """Parser for the lite.duckduckgo.com results page (table-based layout)."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.results: list[dict[str, str]] = []
        self._capture_title = False
        self._capture_snippet = False
        self._current: dict[str, str] | None = None
        self._text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr = {k: v or "" for k, v in attrs}

        if tag == "a" and "result-link" in attr.get("class", ""):
            self._current = {
                "title": "",
                "url": _clean_duckduckgo_url(attr.get("href", "")),
                "snippet": "",
            }
            self._capture_title = True
            self._text = []
            return

        if (
            self._current is not None
            and tag == "td"
            and "result-snippet" in attr.get("class", "")
        ):
            self._capture_snippet = True
            self._text = []

    def handle_data(self, data: str) -> None:
        if self._capture_title or self._capture_snippet:
            text = data.strip()
            if text:
                self._text.append(text)

    def handle_endtag(self, tag: str) -> None:
        if self._capture_title and tag == "a" and self._current is not None:
            self._current["title"] = _normalize_text(" ".join(self._text))
            self._capture_title = False
            self._text = []
            if self._current["title"] and self._current["url"]:
                self.results.append(self._current)
            return

        if self._capture_snippet and tag == "td" and self.results:
            self.results[-1]["snippet"] = _normalize_text(" ".join(self._text))
            self._capture_snippet = False
            self._text = []


async def _provider_ddg_lite(client: httpx.AsyncClient, query: str, limit: int) -> list[dict[str, str]]:
    response = await client.get(
        "https://lite.duckduckgo.com/lite/",
        params={"q": query, "kl": "us-en"},
        headers={
            "User-Agent": "Mozilla/5.0 (compatible; SOC-Explain-Lite/1.0)",
            "Accept": "text/html",
        },
    )
    response.raise_for_status()
    response.encoding = "utf-8"

    parser = _DuckDuckGoLiteParser()
    parser.feed(response.text)

    results, seen = [], set()
    for item in parser.results:
        url = item.get("url", "")
        if not url or url in seen:
            continue
        seen.add(url)
        results.append(
            {
                "title": item.get("title", ""),
                "url": url,
                "snippet": item.get("snippet", ""),
                "source": "duckduckgo_lite",
            }
        )
        if len(results) >= limit:
            break
    return results


# ---------------------------------------------------------------------------
# Provider 6 — Wikipedia REST API (free, ultra-reliable, context only)
# ---------------------------------------------------------------------------

async def _provider_wikipedia(client: httpx.AsyncClient, query: str, limit: int) -> list[dict[str, str]]:
    # Step 1: search Wikipedia for matching titles
    search_resp = await client.get(
        "https://en.wikipedia.org/w/api.php",
        params={
            "action": "query",
            "list": "search",
            "srsearch": query,
            "srlimit": min(limit, 5),
            "format": "json",
            "utf8": 1,
        },
        headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
    )
    search_resp.raise_for_status()
    hits = (search_resp.json().get("query") or {}).get("search") or []

    results = []
    for hit in hits[:limit]:
        title = hit.get("title", "")
        if not title:
            continue
        snippet = _normalize_text(hit.get("snippet", ""))
        url = f"https://en.wikipedia.org/wiki/{quote_plus(title.replace(' ', '_'))}"
        results.append(
            {
                "title": f"Wikipedia: {title}",
                "url": url,
                "snippet": snippet,
                "source": "wikipedia",
            }
        )
    return results


# ---------------------------------------------------------------------------
# Provider chain runner
# ---------------------------------------------------------------------------

# Order: paid → free scraped → free API. First non-empty result wins.
_PROVIDERS: list[tuple[str, Callable[..., Awaitable[list[dict[str, str]]]]]] = [
    ("brave", _provider_brave),
    ("tavily", _provider_tavily),
    ("serper", _provider_serper),
    ("duckduckgo", _provider_ddg_html),
    ("duckduckgo_lite", _provider_ddg_lite),
    ("wikipedia", _provider_wikipedia),
]


def _is_provider_configured(name: str) -> bool:
    """Return False for paid providers without an API key so we skip them silently."""
    if name == "brave":
        return bool(os.getenv("BRAVE_SEARCH_API_KEY", "").strip())
    if name == "tavily":
        return bool(os.getenv("TAVILY_API_KEY", "").strip())
    if name == "serper":
        return bool(os.getenv("SERPER_API_KEY", "").strip())
    return True


def configured_providers() -> list[str]:
    """Public helper — returns the providers that will be tried for a query."""
    return [name for name, _ in _PROVIDERS if _is_provider_configured(name)]


async def search_web(query: str, limit: int = DEFAULT_LIMIT) -> dict[str, Any]:
    """
    Search the public web for OSINT context, falling back through providers.

    Returns a dict with keys:
        query              — normalized query string
        provider           — provider that produced the results (or None)
        providers_tried    — list of {name, status, error?} entries
        results            — list of {title, url, snippet, source}
        url                — convenience link to the provider's results page
        error              — populated only when all providers failed
    """
    clean_query = (query or "").strip()
    bounded_limit = max(1, min(limit, MAX_LIMIT))
    if not clean_query:
        return _empty_result(query, error="Search query is empty.")

    tried: list[dict[str, str]] = []

    async with httpx.AsyncClient(timeout=DEFAULT_TIMEOUT, follow_redirects=True) as client:
        for name, fn in _PROVIDERS:
            if not _is_provider_configured(name):
                tried.append({"name": name, "status": "skipped"})
                continue

            try:
                results = await fn(client, clean_query, bounded_limit)
            except httpx.HTTPError as exc:
                log.info("Web search provider %s failed for %r: %s", name, clean_query, exc)
                tried.append({"name": name, "status": "error", "error": str(exc)})
                continue
            except Exception as exc:  # noqa: BLE001 — never let a provider abort the chain
                log.warning("Web search provider %s raised unexpectedly: %s", name, exc)
                tried.append({"name": name, "status": "error", "error": str(exc)})
                continue

            if results:
                tried.append({"name": name, "status": "ok", "result_count": str(len(results))})
                return {
                    "query": clean_query,
                    "provider": name,
                    "providers_tried": tried,
                    "results": results[:bounded_limit],
                    "url": _provider_results_url(name, clean_query),
                    "note": (
                        "Public web snippets only. Verify source reputation before relying "
                        "on results."
                    ),
                }

            tried.append({"name": name, "status": "empty"})

    return {
        "query": clean_query,
        "provider": None,
        "providers_tried": tried,
        "results": [],
        "url": f"https://duckduckgo.com/?q={quote_plus(clean_query)}",
        "error": "All search providers returned no results.",
    }


def _provider_results_url(provider: str, query: str) -> str:
    """Best-effort link to open the same query on the provider's website."""
    q = quote_plus(query)
    if provider == "wikipedia":
        return f"https://en.wikipedia.org/wiki/Special:Search?search={q}"
    if provider == "brave":
        return f"https://search.brave.com/search?q={q}"
    if provider == "duckduckgo_lite":
        return f"https://lite.duckduckgo.com/lite/?q={q}"
    return f"https://duckduckgo.com/?q={q}"


# ---------------------------------------------------------------------------
# Sync wrapper for the agent's synchronous tool executor.
# ---------------------------------------------------------------------------

def online_search(query: str, limit: int = DEFAULT_LIMIT) -> dict[str, Any]:
    """Synchronous wrapper used by the agent's ToolExecutor."""
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        loop = None

    if loop and loop.is_running():
        # Should not normally happen because ToolExecutor runs us in a thread,
        # but guard anyway by spinning up a private loop.
        new_loop = asyncio.new_event_loop()
        try:
            return new_loop.run_until_complete(search_web(query=query, limit=limit))
        finally:
            new_loop.close()

    return asyncio.run(search_web(query=query, limit=limit))
