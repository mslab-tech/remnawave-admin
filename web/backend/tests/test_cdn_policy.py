"""CDN-политика: контракт команды, классификация, дедуп, гистерезис, API.

Главное здесь — контракт: команду, которую собирает панель, агент обязан
разобрать без ошибок (раздел 6.4 ТЗ), и fail-open: мобильные, неизвестные
и IPv6 никогда не попадают в allowlist (раздел 7.2 ТЗ).
"""
import json
import sys
import time
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from pydantic import ValidationError

# Агент живёт отдельным пакетом и в панель не импортируется — добавляем
# его каталог в путь, как это делает сам агент при запуске.
AGENT_ROOT = Path(__file__).resolve().parents[3] / "node-agent"
if str(AGENT_ROOT) not in sys.path:
    sys.path.insert(0, str(AGENT_ROOT))

from src import shaper as agent_shaper  # noqa: E402

from shared import geoip  # noqa: E402
from web.backend.api.v2.cdn_policy import PolicyIn, get_node_ips, label_for_ip  # noqa: E402
from web.backend.core import cdn_policy  # noqa: E402

NODE = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
NODE2 = "bbbbbbbb-cccc-dddd-eeee-aaaaaaaaaaaa"

RULE_SHAPE = {"port": 14446, "action": "shape", "rate_kbit": 512}
RULE_DROP = {"port": 14447, "action": "drop", "rate_kbit": 0}
POLICY = {"enabled": True, "policy": [
    {"node_uuid": NODE, "inbounds": [
        {"tag": "cdn-in", "port": 14446, "action": "shape", "rate_kbit": 512},
        {"tag": "cdn-drop", "port": 14447, "action": "drop", "rate_kbit": 0},
    ]},
], "retired_nodes": []}


@pytest.fixture(autouse=True)
def clean_memory():
    """Отпечатки, гистерезис и кэш классификации не течут между тестами."""
    cdn_policy._sent.clear()
    cdn_policy._hysteresis.clear()
    geoip._classify_clear_cache()
    yield
    cdn_policy._sent.clear()
    cdn_policy._hysteresis.clear()
    geoip._classify_clear_cache()


class TestValidation:
    def test_shape_requires_rate(self):
        with pytest.raises(ValidationError, match="rate_kbit"):
            PolicyIn(**{"enabled": True, "policy": [
                {"node_uuid": NODE, "inbounds": [{"port": 443, "action": "shape"}]}]})

    @pytest.mark.parametrize("rate", [0, 63, 1_000_001])
    def test_rate_out_of_range_is_rejected(self, rate):
        with pytest.raises(ValidationError, match="rate_kbit"):
            PolicyIn(**{"enabled": True, "policy": [
                {"node_uuid": NODE, "inbounds": [
                    {"port": 443, "action": "shape", "rate_kbit": rate}]}]})

    def test_drop_needs_no_rate(self):
        assert PolicyIn(**POLICY).policy[0].inbounds[1].rate_kbit == 0

    def test_bad_action_is_rejected(self):
        with pytest.raises(ValidationError, match="action"):
            PolicyIn(**{"enabled": True, "policy": [
                {"node_uuid": NODE, "inbounds": [
                    {"port": 443, "action": "throttle", "rate_kbit": 512}]}]})

    def test_duplicate_node_is_rejected(self):
        with pytest.raises(ValidationError, match="duplicate node"):
            PolicyIn(**{"enabled": True, "policy": [
                {"node_uuid": NODE, "inbounds": []},
                {"node_uuid": NODE, "inbounds": []}]})

    def test_duplicate_port_is_rejected(self):
        with pytest.raises(ValidationError, match="duplicate inbound port"):
            PolicyIn(**{"enabled": True, "policy": [
                {"node_uuid": NODE, "inbounds": [
                    {"port": 443, "action": "drop"},
                    {"port": 443, "action": "shape", "rate_kbit": 512}]}]})


class TestContractWithAgent:
    def test_command_is_accepted_by_the_agent(self):
        command = cdn_policy.build_command([RULE_SHAPE, RULE_DROP], ["1.2.3.4"])
        rules, skipped_rules = agent_shaper.parse_cdn_policy(command["rules"])
        clients, skipped_clients = agent_shaper.parse_cdn_clients(command["clients"])
        assert skipped_rules == 0 and skipped_clients == 0
        assert rules == {14446: ("shape", 512), 14447: ("drop", 0)}
        assert clients == {"1.2.3.4"}

    def test_command_type_and_id(self):
        from src.command_runner import ALLOWED_COMMAND_TYPES

        command = cdn_policy.build_command([RULE_SHAPE], ["1.2.3.4"])
        assert command["type"] in ALLOWED_COMMAND_TYPES
        assert command["command_id"] == cdn_policy.COMMAND_ID

    def test_empty_command_clears_everything(self):
        """Пустая политика — так агент снимает всё один раз (раздел 6.4 ТЗ)."""
        command = cdn_policy.build_command([], [])
        assert command["rules"] == [] and command["clients"] == []

    def test_label_matches_agent_label_key(self):
        """Метка для карточки в панели — та же, что строит nginx и cdn_label_key."""
        label = label_for_ip("85.140.0.2")
        assert label == "fd00:1::85:140:0:2"
        key = agent_shaper.cdn_label_key("85.140.0.2")
        assert key is not None
        import struct
        packed = struct.pack(">8H", 0xFD00, 1, 0, 0,
                             *(int(g, 16) for g in label.split("::")[1].split(":")))
        assert key == packed
        assert label_for_ip("2001:db8::1") is None
        assert label_for_ip("garbage") is None


class TestAgentVersion:
    @pytest.mark.parametrize("version,ok", [
        ("1.10.0", True), ("1.10.2", True), ("2.0.0-rc1", True),
        ("1.9.3", False), ("1.9", False), (None, False), ("", False), ("garbage", False),
    ])
    def test_supports(self, version, ok):
        assert cdn_policy.supports(version) is ok


class TestNodeIps:
    @pytest.mark.asyncio
    async def test_only_returns_activity_from_cdn_inbounds(self, monkeypatch):
        from web.backend.api.v2 import cdn_policy as api
        from web.backend.api.v2 import collector
        from web.backend.core import api_helper

        monkeypatch.setattr(api, "check_access", AsyncMock(return_value=True))
        monkeypatch.setattr(api_helper, "fetch_nodes_from_api", AsyncMock(return_value=[{
            "uuid": NODE,
            "configProfile": {"activeInbounds": [
                {"tag": "cdn-in", "rawInbound": {"listen": "::1", "port": 14446}},
                {"tag": "direct-in", "rawInbound": {"listen": "0.0.0.0", "port": 443}},
            ]},
        }]))
        monkeypatch.setattr(collector, "cdn_live_ips", lambda: {NODE: {
            "cdn-in": ["2.2.2.2"],
            "direct-in": ["3.3.3.3"],
        }})
        monkeypatch.setattr(collector, "cdn_live_user_ids", lambda: {NODE: {
            "cdn-in": {"2.2.2.2": ["user-1"]},
            "direct-in": {"3.3.3.3": ["user-2"]},
        }})
        from shared.database import db_service
        monkeypatch.setattr(
            db_service,
            "get_user_labels_by_uuids",
            AsyncMock(return_value={"user-1": {"username": "alice", "short_uuid": "a1"}}),
        )
        monkeypatch.setattr(
            geoip, "classify_mobile_ips",
            AsyncMock(return_value={"2.2.2.2": geoip.CLASS_NON_MOBILE}),
        )
        monkeypatch.setattr(cdn_policy, "load", AsyncMock(return_value={"policy": []}))

        result = await get_node_ips(NODE, MagicMock())

        assert [row["ip"] for row in result["ips"]] == ["2.2.2.2"]
        assert result["counts"]["non_mobile"] == 1
        assert result["ips"][0]["clients"] == [
            {"uuid": "user-1", "username": "alice", "short_uuid": "a1"},
        ]
        assert result["ips"][0]["client_count"] == 1

    @pytest.mark.asyncio
    async def test_hides_client_identity_without_users_view(self, monkeypatch):
        from web.backend.api.v2 import cdn_policy as api
        from web.backend.api.v2 import collector
        from web.backend.core import api_helper
        from shared.database import db_service
        from web.backend.api.deps import AdminUser

        monkeypatch.setattr(api, "check_access", AsyncMock(return_value=True))
        monkeypatch.setattr(api_helper, "fetch_nodes_from_api", AsyncMock(return_value=[{
            "uuid": NODE,
            "configProfile": {"activeInbounds": [
                {"tag": "cdn-in", "rawInbound": {"listen": "::1", "port": 14446}},
            ]},
        }]))
        monkeypatch.setattr(collector, "cdn_live_ips", lambda: {NODE: {"cdn-in": ["2.2.2.2"]}})
        monkeypatch.setattr(collector, "cdn_live_user_ids", lambda: {
            NODE: {"cdn-in": {"2.2.2.2": ["user-1"]}},
        })
        monkeypatch.setattr(geoip, "classify_mobile_ips", AsyncMock(return_value={
            "2.2.2.2": geoip.CLASS_NON_MOBILE,
        }))
        monkeypatch.setattr(cdn_policy, "load", AsyncMock(return_value={"policy": []}))
        labels = AsyncMock(return_value={})
        monkeypatch.setattr(db_service, "get_user_labels_by_uuids", labels)

        admin = AdminUser(account_id=1, role="operator", permissions={("nodes", "view")})
        result = await get_node_ips(NODE, admin)

        assert result["ips"][0]["clients"] == []
        assert result["ips"][0]["client_count"] == 1
        labels.assert_not_awaited()


class TestClassify:
    def _service(self, mapping):
        svc = MagicMock()
        async def lookup(ip):
            return mapping.get(ip)
        svc.lookup = lookup
        return svc

    @pytest.mark.asyncio
    async def test_mobile_non_mobile_unknown(self):
        mobile = geoip.IPMetadata(ip="1.1.1.1", country_code="RU", is_mobile=True)
        home = geoip.IPMetadata(ip="2.2.2.2", country_code="RU", is_mobile=False)
        mapping = {"1.1.1.1": mobile, "2.2.2.2": home}
        with patch.object(geoip, "get_geoip_service", lambda: self._service(mapping)):
            classes = await geoip.classify_mobile_ips(["1.1.1.1", "2.2.2.2", "3.3.3.3"])
        assert classes["1.1.1.1"] == geoip.CLASS_MOBILE
        assert classes["2.2.2.2"] == geoip.CLASS_NON_MOBILE
        assert classes["3.3.3.3"] == geoip.CLASS_UNKNOWN  # GeoIP не знает

    @pytest.mark.asyncio
    async def test_ipv6_and_garbage_are_unknown(self):
        svc = MagicMock()
        with patch.object(geoip, "get_geoip_service", lambda: svc):
            classes = await geoip.classify_mobile_ips(["2001:db8::1", "not-an-ip"])
        assert classes["2001:db8::1"] == geoip.CLASS_UNKNOWN
        assert classes["not-an-ip"] == geoip.CLASS_UNKNOWN
        svc.lookup.assert_not_called()  # без запросов к GeoIP

    @pytest.mark.asyncio
    async def test_lookup_failure_is_fail_open(self):
        svc = MagicMock()
        svc.lookup = AsyncMock(side_effect=RuntimeError("api down"))
        with patch.object(geoip, "get_geoip_service", lambda: svc):
            classes = await geoip.classify_mobile_ips(["1.1.1.1"])
        assert classes["1.1.1.1"] == geoip.CLASS_UNKNOWN  # не ограничиваем

    @pytest.mark.asyncio
    async def test_private_is_unknown(self):
        meta = geoip.IPMetadata(ip="10.0.0.1", country_code="PRIVATE", is_mobile=False)
        with patch.object(geoip, "get_geoip_service",
                          lambda: self._service({"10.0.0.1": meta})):
            classes = await geoip.classify_mobile_ips(["10.0.0.1"])
        assert classes["10.0.0.1"] == geoip.CLASS_UNKNOWN

    @pytest.mark.asyncio
    async def test_known_class_is_cached_and_not_refetched(self):
        meta = geoip.IPMetadata(ip="1.1.1.1", country_code="RU", is_mobile=False)
        svc = self._service({"1.1.1.1": meta})
        with patch.object(geoip, "get_geoip_service", lambda: svc):
            first = await geoip.classify_mobile_ips(["1.1.1.1"])
            second = await geoip.classify_mobile_ips(["1.1.1.1"])
        assert first == second == {"1.1.1.1": geoip.CLASS_NON_MOBILE}

    @pytest.mark.asyncio
    async def test_quota_limits_lookups_per_tick(self):
        """Не больше max_lookups свежих запросов: остаток — unknown до след. тиков."""
        svc = MagicMock()
        svc.lookup = AsyncMock(return_value=geoip.IPMetadata(ip="x", is_mobile=False))
        ips = [f"1.1.1.{i}" for i in range(30)]
        with patch.object(geoip, "get_geoip_service", lambda: svc):
            classes = await geoip.classify_mobile_ips(ips, max_lookups=20)
        assert svc.lookup.await_count == 20
        assert sum(1 for c in classes.values() if c == geoip.CLASS_UNKNOWN) == 10


class TestAllowlist:
    def _live(self, mapping):
        from web.backend.api.v2 import collector
        return patch.object(collector, "cdn_live_ips", lambda *a, **kw: mapping)

    @pytest.mark.asyncio
    async def test_only_confirmed_non_mobile_get_in(self):
        mapping = {"1.1.1.1": geoip.CLASS_MOBILE,
                   "2.2.2.2": geoip.CLASS_NON_MOBILE,
                   "3.3.3.3": geoip.CLASS_UNKNOWN}
        with self._live({NODE: {"cdn-in": ["1.1.1.1", "2.2.2.2", "3.3.3.3"]}}), \
             patch("shared.geoip.classify_mobile_ips",
                   AsyncMock(side_effect=lambda ips, max_lookups=20: {ip: mapping[ip] for ip in ips if ip in mapping})):
            allowlist = await cdn_policy._allowlist(NODE, [20])
        assert allowlist == ["2.2.2.2"]

    @pytest.mark.asyncio
    async def test_hysteresis_keeps_ip_after_pause(self):
        """Адрес не мигает: после паузы в трафике держится ещё 15 минут."""
        mapping = {"2.2.2.2": geoip.CLASS_NON_MOBILE}
        with self._live({NODE: {"cdn-in": ["2.2.2.2"]}}), \
             patch("shared.geoip.classify_mobile_ips",
                   AsyncMock(side_effect=lambda ips, max_lookups=20: {ip: mapping[ip] for ip in ips if ip in mapping})):
            first = await cdn_policy._allowlist(NODE, [20])
        assert first == ["2.2.2.2"]
        with self._live({}), \
             patch("shared.geoip.classify_mobile_ips",
                   AsyncMock(side_effect=lambda ips, max_lookups=20: {ip: mapping[ip] for ip in ips if ip in mapping})):
            second = await cdn_policy._allowlist(NODE, [20])
        assert second == ["2.2.2.2"]

    @pytest.mark.asyncio
    async def test_hysteresis_expires(self):
        mapping = {"2.2.2.2": geoip.CLASS_NON_MOBILE}
        with self._live({NODE: {"cdn-in": ["2.2.2.2"]}}), \
             patch("shared.geoip.classify_mobile_ips",
                   AsyncMock(side_effect=lambda ips, max_lookups=20: {ip: mapping[ip] for ip in ips if ip in mapping})):
            await cdn_policy._allowlist(NODE, [20])
        # Имитация истёкшего гистерезиса: появление было 16 минут назад
        cdn_policy._hysteresis[NODE]["2.2.2.2"] = time.time() - 16 * 60
        with self._live({}), \
             patch("shared.geoip.classify_mobile_ips",
                   AsyncMock(side_effect=lambda ips, max_lookups=20: {ip: mapping[ip] for ip in ips if ip in mapping})):
            allowlist = await cdn_policy._allowlist(NODE, [20])
        assert allowlist == []


class TestDedup:
    def _manager(self, connected=True):
        mgr = MagicMock()
        mgr.is_connected.return_value = connected
        mgr.send_command = AsyncMock(return_value=True)
        return mgr

    @pytest.mark.asyncio
    async def test_same_fingerprint_within_120s_is_not_resent(self):
        mgr = self._manager()
        command = cdn_policy.build_command([RULE_SHAPE], ["1.2.3.4"])
        with patch("web.backend.core.agent_manager.agent_manager", mgr):
            assert await cdn_policy._send(NODE, command, token="tok") is True
            assert await cdn_policy._send(NODE, command, token="tok") is False
        assert mgr.send_command.await_count == 1

    @pytest.mark.asyncio
    async def test_real_change_passes_dedup(self):
        mgr = self._manager()
        with patch("web.backend.core.agent_manager.agent_manager", mgr):
            assert await cdn_policy._send(
                NODE, cdn_policy.build_command([RULE_SHAPE], ["1.2.3.4"]), token="tok") is True
            assert await cdn_policy._send(
                NODE, cdn_policy.build_command([RULE_SHAPE], ["1.2.3.4", "5.6.7.8"]), token="tok") is True
        assert mgr.send_command.await_count == 2

    @pytest.mark.asyncio
    async def test_force_bypasses_dedup(self):
        mgr = self._manager()
        command = cdn_policy.build_command([RULE_SHAPE], ["1.2.3.4"])
        with patch("web.backend.core.agent_manager.agent_manager", mgr):
            assert await cdn_policy._send(NODE, command, token="tok") is True
            assert await cdn_policy._send(NODE, command, token="tok", force=True) is True
        assert mgr.send_command.await_count == 2

    @pytest.mark.asyncio
    async def test_forget_node_forces_resend(self):
        """Агент переподключился — про состояние не помнит, шлём заново."""
        mgr = self._manager()
        command = cdn_policy.build_command([RULE_SHAPE], ["1.2.3.4"])
        with patch("web.backend.core.agent_manager.agent_manager", mgr):
            assert await cdn_policy._send(NODE, command, token="tok") is True
            cdn_policy.forget_node(NODE)
            assert await cdn_policy._send(NODE, command, token="tok") is True
        assert mgr.send_command.await_count == 2


class TestSyncOnce:
    @pytest.mark.asyncio
    async def test_retired_node_gets_empty_policy(self):
        """Выведенная из политики нода получает пустую — агент снимает всё."""
        mgr = MagicMock()
        mgr.is_connected.return_value = True
        mgr.send_command = AsyncMock(return_value=True)
        settings = {"enabled": False, "policy": [], "retired_nodes": [NODE]}
        with patch.object(cdn_policy, "load", AsyncMock(return_value=settings)), \
             patch.object(cdn_policy, "agent_info", AsyncMock(return_value=("tok", "1.10.0"))), \
             patch("web.backend.core.agent_manager.agent_manager", mgr):
            stats = await cdn_policy.sync_once()
        assert stats["sent"] == 1
        payload = mgr.send_command.await_args.args[1]
        assert payload["type"] == "set_cdn_policy"
        assert payload["rules"] == [] and payload["clients"] == []

    @pytest.mark.asyncio
    async def test_old_agent_does_not_get_command(self):
        """Агент ниже 1.10.0 команду не получает — он её не поймёт (тест A15)."""
        mgr = MagicMock()
        mgr.is_connected.return_value = True
        mgr.send_command = AsyncMock(return_value=True)
        with patch.object(cdn_policy, "load", AsyncMock(return_value=POLICY)), \
             patch.object(cdn_policy, "agent_info", AsyncMock(return_value=("tok", "1.9.3"))), \
             patch("web.backend.core.agent_manager.agent_manager", mgr), \
             patch.object(cdn_policy, "_allowlist", AsyncMock(return_value=["1.2.3.4"])):
            stats = await cdn_policy.sync_once()
        assert stats["unsupported"] == 1 and stats["sent"] == 0
        mgr.send_command.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_disabled_policy_sends_nothing(self):
        with patch.object(cdn_policy, "load", AsyncMock(return_value=dict(cdn_policy.DEFAULTS))):
            stats = await cdn_policy.sync_once()
        assert stats == {"sent": 0, "skipped": 0, "unsupported": 0, "offline": 0}


class TestAgentAnswer:
    def _db(self, conn):
        db = MagicMock()
        cm = MagicMock()
        cm.__aenter__ = AsyncMock(return_value=conn)
        cm.__aexit__ = AsyncMock(return_value=False)
        db.acquire = MagicMock(return_value=cm)
        return db

    @pytest.mark.asyncio
    async def test_state_is_stored_as_reported(self):
        conn = AsyncMock()
        state = {"active": True, "rules": 1, "clients": 2, "unchanged": False,
                 "error": None, "drop_error": None}
        with patch("shared.database.db_service", self._db(conn)), \
             patch.object(cdn_policy, "load_status", AsyncMock(return_value={})):
            await cdn_policy.store_result(NODE, {"command_id": "cdn_policy",
                                                 "output": json.dumps(state)})
        stored = json.loads(conn.execute.await_args.args[3])[NODE]
        assert stored["active"] is True
        assert stored["rules"] == 1 and stored["clients"] == 2
        assert "at" in stored

    @pytest.mark.asyncio
    async def test_garbage_answer_is_kept_visible(self):
        conn = AsyncMock()
        with patch("shared.database.db_service", self._db(conn)), \
             patch.object(cdn_policy, "load_status", AsyncMock(return_value={})):
            await cdn_policy.store_result(NODE, {"command_id": "cdn_policy",
                                                 "status": "error", "output": "Unknown command"})
        stored = json.loads(conn.execute.await_args.args[3])[NODE]
        assert stored == {"active": False, "error": "Unknown command", "at": stored["at"]}


class TestSave:
    def _db(self, conn):
        db = MagicMock()
        cm = MagicMock()
        cm.__aenter__ = AsyncMock(return_value=conn)
        cm.__aexit__ = AsyncMock(return_value=False)
        db.acquire = MagicMock(return_value=cm)
        return db

    @pytest.mark.asyncio
    async def test_removed_node_goes_to_retired(self):
        """Нода выпала из политики — она получит пустую, чтобы агент снял всё."""
        conn = AsyncMock()
        old = {"enabled": True, "policy": [
            {"node_uuid": NODE, "inbounds": [
                {"tag": "cdn-in", "port": 14446, "action": "shape", "rate_kbit": 512}]}],
            "retired_nodes": []}
        with patch("shared.database.db_service", self._db(conn)), \
             patch.object(cdn_policy, "load", AsyncMock(return_value=old)):
            saved = await cdn_policy.save({"enabled": True, "policy": []}, "admin")
        assert saved["retired_nodes"] == [NODE]

    @pytest.mark.asyncio
    async def test_retired_is_kept_until_pushed(self):
        conn = AsyncMock()
        old = {"enabled": True, "policy": [], "retired_nodes": [NODE2]}
        with patch("shared.database.db_service", self._db(conn)), \
             patch.object(cdn_policy, "load", AsyncMock(return_value=old)):
            saved = await cdn_policy.save({"enabled": False, "policy": []}, "admin")
        assert saved["retired_nodes"] == [NODE2]


class TestCollectorActivity:
    def _reset_collector(self):
        from web.backend.api.v2 import collector
        collector._cdn_activity.clear()
        collector._cdn_activity_users.clear()
        collector._activity.clear()
        return collector

    def test_batch_fills_cdn_activity(self):
        collector = self._reset_collector()
        from datetime import datetime
        batch = [{
            "user_uuid": "u1", "ip_address": "1.2.3.4", "node_uuid": NODE,
            "device_info": {"inbound_tag": "cdn-in"}, "connected_at": datetime.utcnow(),
        }]
        collector._note_activity(batch)
        live = collector.cdn_live_ips()
        assert live[NODE]["cdn-in"] == ["1.2.3.4"]
        assert collector.cdn_live_user_ids()[NODE]["cdn-in"]["1.2.3.4"] == ["u1"]

    def test_multiple_users_can_share_one_client_ip(self):
        collector = self._reset_collector()
        from datetime import datetime
        batch = [
            {
                "user_uuid": user_uuid, "ip_address": "1.2.3.4", "node_uuid": NODE,
                "device_info": {"inbound_tag": "cdn-in"}, "connected_at": datetime.utcnow(),
            }
            for user_uuid in ("u1", "u2")
        ]
        collector._note_activity(batch)
        assert collector.cdn_live_ips()[NODE]["cdn-in"] == ["1.2.3.4"]
        assert collector.cdn_live_user_ids()[NODE]["cdn-in"]["1.2.3.4"] == ["u1", "u2"]

    def test_old_activity_is_not_live(self):
        collector = self._reset_collector()
        from datetime import datetime, timedelta
        batch = [{
            "user_uuid": "u1", "ip_address": "1.2.3.4", "node_uuid": NODE,
            "device_info": {"inbound_tag": "cdn-in"},
            "connected_at": datetime.utcnow() - timedelta(minutes=10),
        }]
        collector._note_activity(batch)
        assert collector.cdn_live_ips() == {NODE: {"cdn-in": []}}

    def test_batch_without_tag_is_not_counted(self):
        collector = self._reset_collector()
        from datetime import datetime
        batch = [{
            "user_uuid": "u1", "ip_address": "1.2.3.4", "node_uuid": NODE,
            "device_info": {}, "connected_at": datetime.utcnow(),
        }]
        collector._note_activity(batch)
        assert collector.cdn_live_ips() == {}


class TestQueueLag:
    """Аномалия часов от агента: max(down_last − now) в статусе ноды (§13.5 ТЗ)."""

    def _db(self, conn):
        db = MagicMock()
        cm = MagicMock()
        cm.__aenter__ = AsyncMock(return_value=conn)
        cm.__aexit__ = AsyncMock(return_value=False)
        db.acquire = MagicMock(return_value=cm)
        return db

    @pytest.mark.asyncio
    async def test_lag_is_stored_in_node_status(self):
        conn = AsyncMock()
        prev = {NODE: {"active": True, "at": "2026-12-04T00:00:00"}}
        with patch("shared.database.db_service", self._db(conn)), \
             patch.object(cdn_policy, "load_status", AsyncMock(return_value=dict(prev))):
            await cdn_policy.store_queue_lag(NODE, 3.4567)
        stored = json.loads(conn.execute.await_args.args[3])[NODE]
        assert stored["queue_lag_s"] == 3.457
        assert stored["active"] is True
        assert stored["at"] == "2026-12-04T00:00:00"

    @pytest.mark.asyncio
    async def test_lag_none_is_ignored(self):
        conn = AsyncMock()
        with patch("shared.database.db_service", self._db(conn)):
            await cdn_policy.store_queue_lag(NODE, None)
        conn.execute.assert_not_called()

    @pytest.mark.asyncio
    async def test_store_result_keeps_fresh_lag(self):
        """Ответ на set_cdn_policy не затирает свежий queue_lag_s."""
        conn = AsyncMock()
        prev = {NODE: {"queue_lag_s": 4.2}}
        state = {"active": True, "rules": 1, "clients": 1, "unchanged": False,
                 "error": None, "drop_error": None}
        with patch("shared.database.db_service", self._db(conn)), \
             patch.object(cdn_policy, "load_status", AsyncMock(return_value=dict(prev))):
            await cdn_policy.store_result(NODE, {"command_id": "cdn_policy",
                                                 "output": json.dumps(state)})
        stored = json.loads(conn.execute.await_args.args[3])[NODE]
        assert stored["queue_lag_s"] == 4.2
        assert stored["active"] is True
