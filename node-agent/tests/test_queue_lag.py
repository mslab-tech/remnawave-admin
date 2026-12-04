"""Контроль часов шейпера: max(down_last − now) из дампа карт (§13.5 ТЗ).

    cd node-agent && python -m pytest
"""
import json
import os
import struct

os.environ.setdefault("AGENT_NODE_UUID", "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
os.environ.setdefault("AGENT_COLLECTOR_URL", "http://collector.test")
os.environ.setdefault("AGENT_AUTH_TOKEN", "token")

from unittest.mock import AsyncMock, MagicMock

import pytest

from src import shaper
from src.command_runner import CommandRunner


def dump(*down_lasts):
    """Вывод `bpftool -j map dump` для карт состояний: down_last — первый u64."""
    items = []
    for down_last in down_lasts:
        value = struct.pack("<QQ", down_last, 0)
        items.append({
            "key": [f"0x{b:02x}" for b in bytes(16)],
            "value": [f"0x{b:02x}" for b in value],
        })
    return json.dumps(items)


def script_output(clients="[]", cdn="[]"):
    """QUEUE_LAG_DUMP: дамп rws_clients, разделитель, дамп rws_cdn_states."""
    return f"{clients}\n===\n{cdn}\n"


NOW = 1_000 * 10**9


class TestParseQueueLag:
    def test_max_lag_across_both_maps(self):
        out = script_output(dump(NOW + 10**9), dump(NOW + 3_500 * 10**6, NOW + 500 * 10**6))
        assert shaper.parse_queue_lag(out, NOW) == 3.5

    def test_lagging_clocks_give_zero(self):
        assert shaper.parse_queue_lag(script_output(dump(NOW - 5 * 10**9)), NOW) == 0.0

    def test_empty_maps_mean_no_data(self):
        assert shaper.parse_queue_lag(script_output(), NOW) is None
        assert shaper.parse_queue_lag("", NOW) is None

    def test_broken_dump_is_not_an_anomaly(self):
        assert shaper.parse_queue_lag("Error: no map\n===\nnot json", NOW) is None

    def test_malformed_entries_are_skipped(self):
        items = json.loads(dump(NOW + 2 * 10**9))
        items += [{"key": [], "value": ["0x01"]}, {"value": None}, "junk"]
        assert shaper.parse_queue_lag(json.dumps(items), NOW) == 2.0


def runner(dump_output, cdn_loaded=True, shaper_loaded=False, exit_code=0):
    r = CommandRunner.__new__(CommandRunner)
    r._settings = MagicMock(host_mode=False)
    r._cdn_loaded = cdn_loaded
    r._shaper_loaded = shaper_loaded
    r._communicate = AsyncMock(return_value=(dump_output, exit_code))
    r._send = AsyncMock(return_value=True)
    return r


class TestCollectQueueLag:
    @pytest.mark.asyncio
    async def test_no_shaper_no_lag(self):
        r = runner(script_output(dump(NOW + 9 * 10**9)), cdn_loaded=False, shaper_loaded=False)
        assert await r.collect_queue_lag() is None
        r._communicate.assert_not_called()

    @pytest.mark.asyncio
    async def test_lag_from_maps(self, monkeypatch):
        r = runner(script_output(dump(NOW + 2 * 10**9)))
        monkeypatch.setattr("time.monotonic_ns", lambda: NOW)
        assert await r.collect_queue_lag() == 2.0

    @pytest.mark.asyncio
    async def test_failed_dump_gives_no_data(self):
        r = runner("boom", exit_code=1)
        assert await r.collect_queue_lag() is None

    @pytest.mark.asyncio
    async def test_watcher_sends_lag_to_panel(self, monkeypatch):
        import asyncio
        r = runner(script_output(dump(NOW + 3 * 10**9)))
        monkeypatch.setattr("time.monotonic_ns", lambda: NOW)
        shutdown = asyncio.Event()
        task = asyncio.create_task(r.watch_queue_lag(shutdown, interval=0.01))
        await asyncio.sleep(0.1)
        shutdown.set()
        await task
        r._send.assert_called()
        assert r._send.call_args.args[0]["type"] == "queue_lag"
        assert r._send.call_args.args[0]["queue_lag_s"] == 3.0
