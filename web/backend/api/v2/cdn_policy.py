"""CDN-политика: состояние, сохранение и принудительная синхронизация.

Страница «CDN Политики» показывает ноды с CDN-инбаундами (listen ::1),
текущую политику и ответы агентов; сохранение и кнопка «Синхронизировать»
гонят set_cdn_policy на ноды. Ограничения применяются только к подтверждённо
немобильным IPv4 — мобильные, неизвестные и IPv6 проходят без ограничений.
"""
import asyncio
import ipaddress
import json
import logging
from typing import List, Optional

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, Field, field_validator, model_validator

from web.backend.api.deps import AdminUser, get_client_ip, require_permission
from web.backend.core import cdn_policy
from web.backend.core.audit import write_audit_log
from web.backend.core.errors import E, api_error
from web.backend.core.rbac import check_access

logger = logging.getLogger(__name__)

router = APIRouter()

MIN_RATE_KBIT = 64
MAX_RATE_KBIT = 1_000_000
MAX_RULES_PER_NODE = 64


class InboundIn(BaseModel):
    tag: str = ""
    port: int = Field(..., gt=0, lt=65536)
    action: str
    rate_kbit: Optional[int] = None

    @model_validator(mode="after")
    def _complete(self):
        if self.action not in ("shape", "drop"):
            raise ValueError("action must be shape or drop")
        if self.action == "shape":
            if self.rate_kbit is None:
                raise ValueError("rate_kbit is required for shape")
            if not MIN_RATE_KBIT <= self.rate_kbit <= MAX_RATE_KBIT:
                raise ValueError(f"rate_kbit must be {MIN_RATE_KBIT}..{MAX_RATE_KBIT}")
        return self


class NodePolicyIn(BaseModel):
    node_uuid: str
    inbounds: List[InboundIn] = Field(default_factory=list, max_length=MAX_RULES_PER_NODE)


class PolicyIn(BaseModel):
    enabled: bool
    policy: List[NodePolicyIn] = Field(default_factory=list, max_length=256)

    @field_validator("policy")
    @classmethod
    def _unique(cls, policy: List[NodePolicyIn]) -> List[NodePolicyIn]:
        seen = set()
        for entry in policy:
            if entry.node_uuid in seen:
                raise ValueError(f"duplicate node {entry.node_uuid}")
            seen.add(entry.node_uuid)
            ports = [i.port for i in entry.inbounds]
            if len(set(ports)) != len(ports):
                raise ValueError(f"duplicate inbound port on node {entry.node_uuid}")
        return policy


async def _nodes_state() -> List[dict]:
    """Ноды с CDN-инбаундами: версия агента, живые счётчики, сохранённые правила."""
    from web.backend.core.agent_manager import agent_manager
    from web.backend.core.api_helper import fetch_nodes_from_api
    from web.backend.api.v2.collector import _cdn_activity_counts

    try:
        nodes = await fetch_nodes_from_api()
    except Exception as e:
        logger.warning("cdn-policy: не удалось получить список нод: %s", e)
        nodes = []
    settings = await cdn_policy.load()
    status = await cdn_policy.load_status()
    saved = {e["node_uuid"]: e["inbounds"] for e in settings["policy"]}
    counts = _cdn_activity_counts()

    out = []
    for node in nodes:
        inbounds = cdn_policy.cdn_inbounds(node)
        if not inbounds:
            continue
        node_uuid = str(node.get("uuid") or node.get("nodeUuid") or "")
        _, version = await cdn_policy.agent_info(node_uuid)
        configured = {int(i["port"]): i for i in saved.get(node_uuid, [])}
        live = counts.get(node_uuid, {})
        out.append({
            "node_uuid": node_uuid,
            "name": node.get("name"),
            "address": node.get("address") or node.get("domain"),
            "agent": {
                "connected": agent_manager.is_connected(node_uuid),
                "version": version,
                "supported": cdn_policy.supports(version),
                "min_version": ".".join(str(p) for p in cdn_policy.MIN_AGENT_VERSION),
            },
            "status": status.get(node_uuid),
            "inbounds": [
                {
                    "tag": inbound["tag"],
                    "port": inbound["port"],
                    "action": configured.get(inbound["port"], {}).get("action"),
                    "rate_kbit": configured.get(inbound["port"], {}).get("rate_kbit"),
                    "enabled": inbound["port"] in configured,
                    "clients": live.get(inbound["tag"], 0),
                }
                for inbound in inbounds
            ],
        })
    return out


@router.get("")
async def get_policy(admin: AdminUser = Depends(require_permission("nodes", "view"))):
    """Политика, ноды с CDN-инбаундами, ответы агентов и сводка."""
    try:
        settings = await cdn_policy.load()
        nodes = await _nodes_state()
        kpi = await cdn_policy.kpi()
    except Exception as e:
        logger.error("cdn-policy: не удалось собрать состояние: %s", e)
        raise api_error(503, E.DB_UNAVAILABLE)
    return {"settings": settings, "nodes": nodes, "kpi": kpi}


@router.put("")
async def put_policy(
    data: PolicyIn,
    request: Request,
    admin: AdminUser = Depends(require_permission("nodes", "edit")),
):
    """Сохранить политику и запустить синхронизацию."""
    settings = {
        "enabled": data.enabled,
        "policy": [
            {
                "node_uuid": entry.node_uuid,
                "inbounds": [
                    {"tag": i.tag, "port": i.port, "action": i.action,
                     "rate_kbit": i.rate_kbit or 0}
                    for i in entry.inbounds
                ],
            }
            for entry in data.policy
        ],
    }
    try:
        saved = await cdn_policy.save(settings, admin.username)
    except Exception as e:
        logger.error("cdn-policy: не удалось сохранить политику: %s", e)
        raise api_error(503, E.DB_UNAVAILABLE)

    asyncio.create_task(cdn_policy.sync_once())
    await write_audit_log(
        admin_id=admin.account_id,
        admin_username=admin.username,
        action="cdn_policy.update",
        resource="nodes",
        details=json.dumps({
            "enabled": saved["enabled"],
            "nodes": len(saved["policy"]),
            "retired_nodes": saved["retired_nodes"],
        }),
        ip_address=get_client_ip(request),
    )
    return {"success": True, "settings": saved}


@router.post("/sync")
async def sync_now(
    request: Request,
    admin: AdminUser = Depends(require_permission("nodes", "edit")),
):
    """Принудительная отправка текущей политики в обход дедупликации (п. 7.3 ТЗ)."""
    stats = await cdn_policy.sync_once(force=True)
    await write_audit_log(
        admin_id=admin.account_id,
        admin_username=admin.username,
        action="cdn_policy.sync",
        resource="nodes",
        details=json.dumps(stats),
        ip_address=get_client_ip(request),
    )
    return {"success": True, "stats": stats}


def label_for_ip(ip: str) -> Optional[str]:
    """IPv6-метка fd00:1::A:B:C:D — как строит nginx-карта и cdn_label_key агента."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if addr.version != 4:
        return None
    return "fd00:1::" + ":".join(f"{int(o, 16):x}" for o in str(addr).split("."))


@router.get("/nodes/{node_uuid}/ips")
async def get_node_ips(
    node_uuid: str,
    admin: AdminUser = Depends(require_permission("nodes", "view")),
):
    """Allowlist ноды для модального окна: реальный IP, метка, инбаунд, действие."""
    if not await check_access(admin, "node", node_uuid, "view"):
        raise api_error(403, E.FORBIDDEN)
    from shared.geoip import CLASS_MOBILE, CLASS_NON_MOBILE, CLASS_UNKNOWN, classify_mobile_ips
    from web.backend.core.api_helper import fetch_nodes_from_api
    from web.backend.api.v2.collector import cdn_live_ips, cdn_live_user_ids

    nodes = await fetch_nodes_from_api()
    node = next(
        (n for n in nodes if str(n.get("uuid") or n.get("nodeUuid") or "") == node_uuid),
        None,
    )
    cdn_tags = {inbound["tag"] for inbound in cdn_policy.cdn_inbounds(node)} if node else set()
    live = {
        tag: ips
        for tag, ips in cdn_live_ips().get(node_uuid, {}).items()
        if tag in cdn_tags
    }
    live_user_ids = {
        tag: ips
        for tag, ips in cdn_live_user_ids().get(node_uuid, {}).items()
        if tag in cdn_tags
    }
    ips = sorted({ip for tag_ips in live.values() for ip in tag_ips})
    # Карточке можно классифицировать щедрее тика: окно открывается редко
    classes = await classify_mobile_ips(ips, max_lookups=100)
    settings = await cdn_policy.load()
    configured = {}
    for entry in settings["policy"]:
        if entry["node_uuid"] == node_uuid:
            configured = {i["tag"]: i for i in entry["inbounds"]}
            break

    from shared.database import db_service
    user_uuids = sorted({
        user_uuid
        for inbound_ips in live_user_ids.values()
        for client_ids in inbound_ips.values()
        for user_uuid in client_ids
    })
    can_view_users = (
        admin.account_id is None
        or admin.role == "superadmin"
        or admin.has_permission("users", "view")
    )
    user_labels = await db_service.get_user_labels_by_uuids(user_uuids) if can_view_users else {}

    rows = []
    for tag, tag_ips in live.items():
        inbound = configured.get(tag)
        for ip in sorted(tag_ips):
            cls = classes.get(ip, CLASS_UNKNOWN)
            rows.append({
                "ip": ip,
                "label": label_for_ip(ip),
                "inbound": tag,
                "class": cls,
                "in_allowlist": cls == CLASS_NON_MOBILE,
                "action": inbound["action"] if inbound else None,
                "rate_kbit": inbound.get("rate_kbit") if inbound else None,
                "clients": [
                    {
                        "uuid": user_uuid,
                        "username": user_labels.get(user_uuid, {}).get("username"),
                        "short_uuid": user_labels.get(user_uuid, {}).get("short_uuid"),
                    }
                    for user_uuid in live_user_ids.get(tag, {}).get(ip, [])
                    if can_view_users
                ],
                "client_count": len(live_user_ids.get(tag, {}).get(ip, [])),
            })
    return {"node_uuid": node_uuid, "ips": rows,
            "counts": {"mobile": sum(1 for r in rows if r["class"] == CLASS_MOBILE),
                       "non_mobile": sum(1 for r in rows if r["class"] == CLASS_NON_MOBILE),
                       "unknown": sum(1 for r in rows if r["class"] == CLASS_UNKNOWN)}}
