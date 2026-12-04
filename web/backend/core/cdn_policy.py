"""CDN-политика: шейпинг и drop подтверждённо немобильных клиентов за CDN.

Политика живёт в plugin_settings (plugin_id «cdn-policy», ключ policy),
работает агент на ноде: правила и allowlist уходят командой set_cdn_policy
по HMAC-каналу. Агент после перезапуска про настройки не помнит, а правила
tc и ipset не переживают перезагрузку ноды — поэтому тик раз в 30 секунд
догоняет политику, а при подключении агента она отправляется сразу.

В список ограничения попадают только подтверждённо немобильные IPv4
(раздел 7.2 ТЗ): мобильные операторы, неизвестные адреса и IPv6 никогда
не ограничиваются — это fail-open по устройству.
"""
from __future__ import annotations

import hashlib
import json
import logging
import time
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Tuple

from shared.db_schema import NODES_TABLE

logger = logging.getLogger(__name__)

#: По этой метке в ответе агента панель узнаёт результат set_cdn_policy
COMMAND_ID = "cdn_policy"
#: Команду понимает агент начиная с этой версии
MIN_AGENT_VERSION = (1, 10, 0)

#: Плагин — встроенный модуль: настройки в plugin_settings под этим id
PLUGIN_ID = "cdn-policy"
SETTINGS_KEY = "policy"
STATUS_KEY = "status"

#: Тик синхронизации и окно живых адресов из коллектора
TICK_SECONDS = 30
LIVE_WINDOW_MINUTES = 5
#: Не шлём агенту тот же отпечаток чаще, чем раз в столько секунд
DEDUP_SECONDS = 120
#: Гистерезис: адрес держится в allowlist столько после последней активности,
#: чтобы лимит не мигал у клиента с паузами в трафике (раздел 7.4 ТЗ)
HYSTERESIS_MINUTES = 15

DEFAULTS: Dict[str, Any] = {
    "enabled": False,
    "policy": [],
    "retired_nodes": [],
}

_ACTIONS = {"shape", "drop"}
_MAX_RULES_PER_NODE = 64      # размер карты rws_cdn_rules на ноде
_MAX_CLIENTS = 16384          # размер карты rws_cdn_clients на ноде
_LOOPBACK = {"::1"}

# ── Отпечатки и гистерезис в памяти процесса ─────────────────────
# node_uuid → (отпечаток команды, ts отправки): повтор за DEDUP_SECONDS не шлём
_sent: Dict[str, Tuple[str, float]] = {}
# node_uuid → {ip: ts последнего появления живым немобильным} — гистерезис
_hysteresis: Dict[str, Dict[str, float]] = {}


def _json(value):
    return json.loads(value) if isinstance(value, str) else value


def _normalize(settings: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Сохранённое значение к форме DEFAULTS; мусор не считается настройками."""
    if not isinstance(settings, dict):
        return dict(DEFAULTS)
    return {
        "enabled": bool(settings.get("enabled", False)),
        "policy": list(settings.get("policy") or []),
        "retired_nodes": [str(u) for u in (settings.get("retired_nodes") or [])],
    }


async def _settings_get(key: str) -> Any:
    from shared.database import db_service

    async with db_service.acquire() as conn:
        return await conn.fetchval(
            "SELECT value FROM plugin_settings WHERE plugin_id = $1 AND key = $2",
            PLUGIN_ID, key,
        )


async def _settings_set(key: str, value: Any) -> None:
    from shared.database import db_service

    async with db_service.acquire() as conn:
        await conn.execute(
            """INSERT INTO plugin_settings (plugin_id, key, value, updated_at)
               VALUES ($1, $2, $3::jsonb, NOW())
               ON CONFLICT (plugin_id, key) DO UPDATE SET
                   value = EXCLUDED.value, updated_at = NOW()""",
            PLUGIN_ID, key, json.dumps(value, ensure_ascii=False),
        )


async def load() -> Dict[str, Any]:
    """Сохранённая политика в нормальной форме."""
    return _normalize(_json(await _settings_get(SETTINGS_KEY)))


async def load_status() -> Dict[str, Any]:
    """Последние ответы агентов по нодам: {node_uuid: состояние}."""
    raw = _json(await _settings_get(STATUS_KEY))
    return dict(raw) if isinstance(raw, dict) else {}


async def save(settings: Dict[str, Any], updated_by: str) -> Dict[str, Any]:
    """Сохранить политику; вернуть её вместе с вычисленным retired_nodes.

    Ноды, которые были в политике и выпали из новой редакции, получат
    пустую политику, чтобы агент снял всё (раздел 7.4 ТЗ). Статус при этом
    старым не считается — он про старые настройки.
    """
    old = await load()
    enabled = bool(settings.get("enabled", False))
    policy = []
    for entry in settings.get("policy") or []:
        policy.append({
            "node_uuid": str(entry["node_uuid"]),
            "inbounds": [
                {
                    "tag": str(inbound.get("tag") or ""),
                    "port": int(inbound["port"]),
                    "action": inbound["action"],
                    "rate_kbit": int(inbound.get("rate_kbit") or 0),
                }
                for inbound in entry.get("inbounds") or []
            ],
        })
    old_nodes = {e["node_uuid"] for e in old["policy"]}
    new_nodes = {e["node_uuid"] for e in policy}
    retired = sorted(set(old["retired_nodes"]) | (old_nodes - new_nodes))
    value = {"enabled": enabled, "policy": policy, "retired_nodes": retired}
    await _settings_set(SETTINGS_KEY, value)
    logger.info("CDN policy saved by %s: enabled=%s, nodes=%d, retired=%d",
                updated_by, enabled, len(policy), len(retired))
    return value


def _fingerprint(command: Dict[str, Any]) -> str:
    """Отпечаток тела команды: повторная отправка того же не нужна."""
    body = json.dumps(command, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(body.encode()).hexdigest()


def build_command(rules: List[Dict[str, Any]], clients: List[str]) -> Dict[str, Any]:
    """Тело команды агенту — ровно то, что разбирает node-agent (раздел 6.4 ТЗ)."""
    return {
        "type": "set_cdn_policy",
        "command_id": COMMAND_ID,
        "rules": [
            {
                "port": int(rule["port"]),
                "action": rule["action"],
                "rate_kbit": int(rule.get("rate_kbit") or 0),
            }
            for rule in rules
        ],
        "clients": list(clients),
    }


def version_tuple(version: Optional[str]) -> Tuple[int, ...]:
    parts = []
    for chunk in str(version or "").split("."):
        digits = "".join(ch for ch in chunk if ch.isdigit())
        if not digits:
            break
        parts.append(int(digits))
    return tuple(parts)


def supports(version: Optional[str]) -> bool:
    """Понимает ли агент команду. Версия неизвестна — считаем, что нет."""
    parsed = version_tuple(version)
    return bool(parsed) and parsed >= MIN_AGENT_VERSION


async def agent_info(node_uuid: str) -> Tuple[Optional[str], Optional[str]]:
    """Токен агента (для подписи) и его версия из последнего отчёта."""
    from shared.database import db_service

    async with db_service.acquire() as conn:
        row = await conn.fetchrow(
            f"SELECT agent_token, agent_version FROM {NODES_TABLE} WHERE uuid = $1::uuid", node_uuid,
        )
    if not row:
        return None, None
    return row["agent_token"], row["agent_version"]


async def _send(node_uuid: str, command: Dict[str, Any], token: Optional[str] = None,
                force: bool = False) -> bool:
    """Подписать и отправить команду агенту с дедупликацией по отпечатку."""
    from web.backend.core.agent_hmac import sign_command_with_ts
    from web.backend.core.agent_manager import agent_manager

    if not agent_manager.is_connected(node_uuid):
        return False
    fingerprint = _fingerprint(command)
    if not force:
        prev = _sent.get(node_uuid)
        if prev and prev[0] == fingerprint and time.time() - prev[1] < DEDUP_SECONDS:
            return False
    if token is None:
        token, _ = await agent_info(node_uuid)
    if not token:
        return False
    payload, signature = sign_command_with_ts(command, token)
    payload["_sig"] = signature
    sent = await agent_manager.send_command(node_uuid, payload)
    if sent:
        _sent[node_uuid] = (fingerprint, time.time())
    return sent


def forget_node(node_uuid: str) -> None:
    """Забыть отпечаток ноды: агент переподключился и про состояние не помнит."""
    _sent.pop(node_uuid, None)


def cdn_inbounds(node: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Инбаунды ноды, которые слушают ::1 — реально работают по CDN-схеме.

    Клиенты приходят на них через nginx с меткой fd00:1::…, поэтому только
    они подчиняются CDN-политике; у остальных инбаундов реальный адрес
    клиента виден напрямую и политике не подвластен.
    """
    profile = node.get("configProfile") or {}
    inbounds = []
    for inbound in profile.get("activeInbounds") or []:
        raw = inbound.get("rawInbound") or {}
        listen = str(raw.get("listen") or "").strip().lower()
        port = raw.get("port", inbound.get("port"))
        if listen not in _LOOPBACK or not isinstance(port, int):
            continue
        if not 0 < port < 65536:
            continue
        inbounds.append({"tag": str(inbound.get("tag") or raw.get("tag") or ""), "port": port})
    return sorted(inbounds, key=lambda x: x["port"])


async def _allowlist(node_uuid: str, classify_quota) -> List[str]:
    """Подтверждённо немобильные живые IPv4 ноды с гистерезисом.

    classify_quota — список из одного числа: общий потолок GeoIP-запросов
    на тик по всем нодам, чтобы коллектор не дёргал провайдеров пачками.
    """
    from shared.geoip import CLASS_NON_MOBILE, classify_mobile_ips
    from web.backend.api.v2.collector import cdn_live_ips

    now = time.time()
    live = cdn_live_ips(LIVE_WINDOW_MINUTES).get(node_uuid, {})
    live_ips = {ip for ips in live.values() for ip in ips}
    held = _hysteresis.setdefault(node_uuid, {})
    # Протухшие записи гистерезиса выбрасываем: пауза дольше окна — адрес ушёл
    for ip in [ip for ip, ts in held.items() if now - ts > HYSTERESIS_MINUTES * 60]:
        del held[ip]

    classes = await classify_mobile_ips(sorted(live_ips), max_lookups=classify_quota[0])
    classify_quota[0] = max(0, classify_quota[0] - len(live_ips))
    for ip, cls in classes.items():
        if cls == CLASS_NON_MOBILE:
            held[ip] = now
    return sorted(held.keys())[:_MAX_CLIENTS]


def _rules_for_node(entry: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Правила ноды из сохранённой политики в форме команды §6.4."""
    rules = []
    for inbound in entry.get("inbounds") or []:
        rule = {"port": int(inbound["port"]), "action": inbound["action"]}
        if rule["action"] == "shape":
            rule["rate_kbit"] = int(inbound.get("rate_kbit") or 0)
        rules.append(rule)
    return rules[:_MAX_RULES_PER_NODE]


async def sync_once(force: bool = False) -> Dict[str, int]:
    """Один проход синхронизации: догнать политику на ноды.

    Ноды из политики получают правила и allowlist, выведенные (retired) —
    пустую политику, чтобы агент снял всё. Агент без версии 1.10.0 команду
    не получает: старый агент её не поймёт, а обновлённый получит при
    переподключении (push_on_connect).
    """
    stats = {"sent": 0, "skipped": 0, "unsupported": 0, "offline": 0}
    settings = await load()
    classify_quota = [0]
    if not settings["enabled"] and not settings["retired_nodes"]:
        return stats

    targets: Dict[str, Tuple[List[Dict[str, Any]], List[str]]] = {}
    if settings["enabled"]:
        classify_quota = [20]  # не больше 20 GeoIP-запросов на тик (раздел 7.2 ТЗ)
        for entry in settings["policy"]:
            node_uuid = entry["node_uuid"]
            rules = _rules_for_node(entry)
            clients = await _allowlist(node_uuid, classify_quota) if rules else []
            targets[node_uuid] = (rules, clients)
    for node_uuid in settings["retired_nodes"]:
        targets.setdefault(node_uuid, ([], []))

    for node_uuid, (rules, clients) in targets.items():
        token, version = await agent_info(node_uuid)
        if settings["enabled"] and rules and not supports(version):
            stats["unsupported"] += 1
            continue
        command = build_command(rules, clients)
        from web.backend.core.agent_manager import agent_manager
        if not agent_manager.is_connected(node_uuid):
            stats["offline"] += 1
            continue
        if await _send(node_uuid, command, token, force=force):
            stats["sent"] += 1
        else:
            stats["skipped"] += 1
    return stats


async def tick_loop() -> None:
    """Фоновый тик: раз в TICK_SECONDS догоняет политику до нод."""
    import asyncio

    while True:
        await asyncio.sleep(TICK_SECONDS)
        try:
            await sync_once()
        except Exception as e:
            logger.warning("CDN policy tick failed: %s", e, exc_info=True)


async def push_on_connect(node_uuid: str, token: str) -> None:
    """Агент подключился — догнать его сразу, в обход дедупликации.

    Агент после перезапуска про состояние не помнит, поэтому отпечаток
    забываем: он означал «у агента всё на месте», а это уже неправда.
    """
    settings = await load()
    forget_node(node_uuid)
    if not settings["enabled"] and node_uuid not in settings["retired_nodes"]:
        return
    rules: List[Dict[str, Any]] = []
    clients: List[str] = []
    if settings["enabled"]:
        for entry in settings["policy"]:
            if entry["node_uuid"] == node_uuid:
                rules = _rules_for_node(entry)
                clients = await _allowlist(node_uuid, [20]) if rules else []
                break
    if not supports((await agent_info(node_uuid))[1]) and rules:
        return
    await _send(node_uuid, build_command(rules, clients), token, force=True)


async def store_queue_lag(node_uuid: str, lag_s: Optional[float]) -> None:
    """Записать максимум (down_last − now) от агента в статус ноды (§13.5 ТЗ).

    Отдельное сообщение queue_lag приходит раз в минуту между ответами на
    set_cdn_policy; в сохранённое состояние ноды просто добавляем поле —
    панель поднимет бейдж «Аномалия очереди», когда лаг выше горизонта.
    """
    if lag_s is None:
        return
    status = await load_status()
    state = dict(status.get(node_uuid) or {})
    state["queue_lag_s"] = round(float(lag_s), 3)
    state.setdefault("at", datetime.utcnow().isoformat())
    status[node_uuid] = state
    await _settings_set(STATUS_KEY, status)


async def store_result(node_uuid: str, msg: Dict[str, Any]) -> None:
    """Сохранить ответ агента на set_cdn_policy (раздел 7.3 ТЗ)."""
    output = msg.get("output") or ""
    try:
        state = json.loads(output)
        if not isinstance(state, dict):
            raise ValueError("not an object")
    except ValueError:
        # Старый или сломанный агент — сохраняем как есть, чтобы было видно
        state = {"active": False, "error": output[-500:] or str(msg.get("status") or "unknown")}

    status = await load_status()
    # queue_lag_s живёт между ответами: отдельное сообщение queue_lag,
    # а set_cdn_policy его не несёт — не затираем свежее значение старым
    prev = status.get(node_uuid) or {}
    if "queue_lag_s" in prev and "queue_lag_s" not in state:
        state["queue_lag_s"] = prev["queue_lag_s"]
    status[node_uuid] = {**state, "at": datetime.utcnow().isoformat()}
    await _settings_set(STATUS_KEY, status)
    if state.get("error"):
        logger.warning("CDN policy on %s failed: %s", node_uuid, state["error"])
    elif state.get("drop_error"):
        logger.warning("CDN drop on %s degraded: %s", node_uuid, state["drop_error"])
    # Аномалия очереди (раздел 13.5 ТЗ): агент пришлёт max(down_last − now),
    # когда появится — поле уже уедет в статус и покажется в панели


async def kpi() -> Dict[str, Any]:
    """Сводка для карточек панели: правила и живые адреса в allowlist."""
    settings = await load()
    shape = drop = 0
    if settings["enabled"]:
        for entry in settings["policy"]:
            for inbound in entry.get("inbounds") or []:
                if inbound["action"] == "shape":
                    shape += 1
                elif inbound["action"] == "drop":
                    drop += 1
    allowlist_total = sum(len(ips) for ips in _hysteresis.values())
    return {
        "enabled": settings["enabled"],
        "rules_shape": shape,
        "rules_drop": drop,
        "allowlist_ips": allowlist_total,
        "retired_nodes": len(settings["retired_nodes"]),
    }
