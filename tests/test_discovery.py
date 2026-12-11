"""
Tests for fastrecon.discovery — subdomain sources, retry/backoff, and merge.

HTTP is mocked with aioresponses and backoff sleeps are patched out, so the
suite is fast and never touches the network. This file also fills what was
previously an untested module.
"""

import asyncio
import re

import aiohttp
import pytest
from aioresponses import aioresponses

from fastrecon import discovery
from fastrecon.discovery import (
    _get_with_retry,
    _parse_retry_after,
    discover_crtsh,
    discover_hackertarget,
    discover_rapiddns,
    discover_securitytrails,
    discover_shodan,
    discover_urlscan,
    discover_virustotal,
    run_discovery,
)

TARGET = "example.com"


@pytest.fixture(autouse=True)
def _no_backoff_sleep(monkeypatch):
    """Make backoff instant so retry tests don't actually wait."""
    async def _instant(_):
        return None
    monkeypatch.setattr(discovery.asyncio, "sleep", _instant)


@pytest.fixture(autouse=True)
def _clear_api_keys(monkeypatch):
    """Ensure key-based sources see no key unless a test sets one."""
    for var in ("VIRUSTOTAL_API_KEY", "SECURITYTRAILS_API_KEY", "SHODAN_API_KEY"):
        monkeypatch.delenv(var, raising=False)


class TestParseRetryAfter:
    def test_seconds(self):
        assert _parse_retry_after("5") == 5.0

    def test_empty_and_date_forms_return_none(self):
        assert _parse_retry_after("") is None
        assert _parse_retry_after(None) is None
        assert _parse_retry_after("Wed, 21 Oct 2025 07:28:00 GMT") is None


class TestGetWithRetry:
    @pytest.mark.asyncio
    async def test_success_returns_status_and_text(self):
        url = "https://x.com/a"
        with aioresponses() as m:
            m.get(url, status=200, body="hello")
            async with aiohttp.ClientSession() as s:
                assert await _get_with_retry(s, url) == (200, "hello")

    @pytest.mark.asyncio
    async def test_404_not_retried(self):
        url = "https://x.com/b"
        with aioresponses() as m:
            m.get(url, status=404, body="nope")
            async with aiohttp.ClientSession() as s:
                status, _ = await _get_with_retry(s, url)
                assert status == 404

    @pytest.mark.asyncio
    async def test_429_then_success_retries(self):
        url = re.compile(r"https://x\.com/c.*")
        with aioresponses() as m:
            m.get(url, status=429, headers={"Retry-After": "1"})
            m.get(url, status=200, body="ok")
            async with aiohttp.ClientSession() as s:
                assert await _get_with_retry(s, "https://x.com/c") == (200, "ok")

    @pytest.mark.asyncio
    async def test_persistent_500_exhausts_and_returns_last(self):
        url = re.compile(r"https://x\.com/d.*")
        with aioresponses() as m:
            m.get(url, status=500, body="err", repeat=True)
            async with aiohttp.ClientSession() as s:
                status, _ = await _get_with_retry(s, "https://x.com/d")
                assert status == 500

    @pytest.mark.asyncio
    async def test_timeout_returns_none(self):
        url = re.compile(r"https://x\.com/e.*")
        with aioresponses() as m:
            m.get(url, exception=asyncio.TimeoutError(), repeat=True)
            async with aiohttp.ClientSession() as s:
                assert await _get_with_retry(s, "https://x.com/e") == (None, None)


class TestFreeSources:
    @pytest.mark.asyncio
    async def test_crtsh_parses(self):
        body = '[{"name_value":"a.example.com\\n*.example.com"},{"name_value":"b.example.com"}]'
        with aioresponses() as m:
            m.get(re.compile(r"https://crt\.sh/.*"), status=200, body=body)
            async with aiohttp.ClientSession() as s:
                out = await discover_crtsh(s, TARGET)
                assert out == {"a.example.com", "b.example.com"}  # wildcard dropped

    @pytest.mark.asyncio
    async def test_hackertarget_parses_csv(self):
        body = "www.example.com,1.2.3.4\nmail.example.com,5.6.7.8"
        with aioresponses() as m:
            m.get(re.compile(r"https://api\.hackertarget\.com/.*"), status=200, body=body)
            async with aiohttp.ClientSession() as s:
                out = await discover_hackertarget(s, TARGET)
                assert out == {"www.example.com", "mail.example.com"}

    @pytest.mark.asyncio
    async def test_urlscan_parses(self):
        body = '{"results":[{"page":{"domain":"api.example.com"}},{"page":{"domain":"evil.com"}}]}'
        with aioresponses() as m:
            m.get(re.compile(r"https://urlscan\.io/.*"), status=200, body=body)
            async with aiohttp.ClientSession() as s:
                out = await discover_urlscan(s, TARGET)
                assert out == {"api.example.com"}  # out-of-scope domain excluded

    @pytest.mark.asyncio
    async def test_rapiddns_parses_html(self):
        body = "<table><td>shop.example.com</td><td>1.1.1.1</td><td>other.org</td></table>"
        with aioresponses() as m:
            m.get(re.compile(r"https://rapiddns\.io/.*"), status=200, body=body)
            async with aiohttp.ClientSession() as s:
                out = await discover_rapiddns(s, TARGET)
                assert out == {"shop.example.com"}

    @pytest.mark.asyncio
    async def test_source_failure_is_graceful(self):
        with aioresponses() as m:
            m.get(re.compile(r"https://crt\.sh/.*"), status=503, repeat=True)
            async with aiohttp.ClientSession() as s:
                assert await discover_crtsh(s, TARGET) == set()


class TestKeyBasedSources:
    @pytest.mark.asyncio
    async def test_virustotal_skips_without_key(self):
        async with aiohttp.ClientSession() as s:
            assert await discover_virustotal(s, TARGET) == set()

    @pytest.mark.asyncio
    async def test_securitytrails_skips_without_key(self):
        async with aiohttp.ClientSession() as s:
            assert await discover_securitytrails(s, TARGET) == set()

    @pytest.mark.asyncio
    async def test_shodan_skips_without_key(self):
        async with aiohttp.ClientSession() as s:
            assert await discover_shodan(s, TARGET) == set()

    @pytest.mark.asyncio
    async def test_virustotal_parses_with_key(self, monkeypatch):
        monkeypatch.setenv("VIRUSTOTAL_API_KEY", "k")
        body = '{"data":[{"id":"vt.example.com"},{"id":"api.example.com"}]}'
        with aioresponses() as m:
            m.get(re.compile(r"https://www\.virustotal\.com/.*"), status=200, body=body)
            async with aiohttp.ClientSession() as s:
                out = await discover_virustotal(s, TARGET)
                assert out == {"vt.example.com", "api.example.com"}

    @pytest.mark.asyncio
    async def test_securitytrails_builds_fqdn_from_prefixes(self, monkeypatch):
        monkeypatch.setenv("SECURITYTRAILS_API_KEY", "k")
        body = '{"subdomains":["www","dev"]}'
        with aioresponses() as m:
            m.get(re.compile(r"https://api\.securitytrails\.com/.*"), status=200, body=body)
            async with aiohttp.ClientSession() as s:
                out = await discover_securitytrails(s, TARGET)
                assert out == {"www.example.com", "dev.example.com"}

    @pytest.mark.asyncio
    async def test_shodan_builds_fqdn_from_prefixes(self, monkeypatch):
        monkeypatch.setenv("SHODAN_API_KEY", "k")
        body = '{"subdomains":["cdn","vpn"]}'
        with aioresponses() as m:
            m.get(re.compile(r"https://api\.shodan\.io/.*"), status=200, body=body)
            async with aiohttp.ClientSession() as s:
                out = await discover_shodan(s, TARGET)
                assert out == {"cdn.example.com", "vpn.example.com"}


class TestRunDiscovery:
    @pytest.mark.asyncio
    async def test_merges_sources_and_includes_target(self, monkeypatch):
        async def fake_a(session, target):
            return {"a.example.com"}

        async def fake_b(session, target):
            return {"b.example.com", "a.example.com"}  # overlap deduped by set

        async def empty(*args, **kwargs):
            return set()

        monkeypatch.setattr(discovery, "discover_crtsh", fake_a)
        monkeypatch.setattr(discovery, "discover_hackertarget", fake_b)
        for name in ("discover_alienvault", "discover_urlscan", "discover_rapiddns",
                     "discover_webarchive", "discover_virustotal",
                     "discover_securitytrails", "discover_shodan",
                     "discover_subfinder", "discover_amass"):
            monkeypatch.setattr(discovery, name, empty)

        async with aiohttp.ClientSession() as s:
            out = await run_discovery(s, TARGET)
        assert out == {"a.example.com", "b.example.com", TARGET}

    @pytest.mark.asyncio
    async def test_one_source_raising_does_not_break_merge(self, monkeypatch):
        async def good(session, target):
            return {"good.example.com"}

        async def boom(*args, **kwargs):
            raise RuntimeError("source exploded")

        async def empty(*args, **kwargs):
            return set()

        monkeypatch.setattr(discovery, "discover_crtsh", good)
        monkeypatch.setattr(discovery, "discover_hackertarget", boom)
        for name in ("discover_alienvault", "discover_urlscan", "discover_rapiddns",
                     "discover_webarchive", "discover_virustotal",
                     "discover_securitytrails", "discover_shodan",
                     "discover_subfinder", "discover_amass"):
            monkeypatch.setattr(discovery, name, empty)

        async with aiohttp.ClientSession() as s:
            out = await run_discovery(s, TARGET)
        assert "good.example.com" in out and TARGET in out
