"""CDN-политика: метка клиента, разбор команды set_cdn_policy и скрипты lo.

Живая проверка программы eBPF и правил tc/ipset идёт стендом на ядре;
здесь — метка fd00:1::…, валидация полей и правила «снимаем только своё».

    cd node-agent && python -m pytest
"""
import ipaddress
import json
import shutil
import struct
import subprocess

from unittest.mock import AsyncMock, MagicMock

import pytest

from src import shaper
from src.command_runner import ALLOWED_COMMAND_TYPES, CommandRunner


def _hex(data: bytes) -> str:
    return " ".join(f"{b:02x}" for b in data)


RULES = {4444: ("shape", 1024), 4446: ("drop", 0)}
CLIENTS = {"5.165.208.52", "82.200.17.67"}


class TestCdnLabelKey:
    """Метка fd00:1::A:B:C:D: октет записан десятичными цифрами, но читается
    как шестнадцатеричная группа — так строит метку nginx-карта."""

    @pytest.mark.parametrize("ip, expected", [
        ("5.165.208.52", "fd 00 00 01 00 00 00 00 00 05 01 65 02 08 00 52"),
        ("82.200.17.67", "fd 00 00 01 00 00 00 00 00 82 02 00 00 17 00 67"),
        ("178.177.222.58", "fd 00 00 01 00 00 00 00 01 78 01 77 02 22 00 58"),
        ("1.2.3.4", "fd 00 00 01 00 00 00 00 00 01 00 02 00 03 00 04"),
        ("10.0.0.1", "fd 00 00 01 00 00 00 00 00 10 00 00 00 00 00 01"),
        ("255.255.255.255", "fd 00 00 01 00 00 00 00 02 55 02 55 02 55 02 55"),
    ])
    def test_control_vectors(self, ip, expected):
        assert _hex(shaper.cdn_label_key(ip)) == expected

    def test_every_octet_is_bijective(self):
        labels = {shaper.cdn_label_key(f"10.10.10.{o}") for o in range(256)}
        assert len(labels) == 256

    def test_matches_nginx_text_form(self):
        """Текст fd00:1::A:B:C:D (группы через двоеточие, как в map nginx),
        разобранный ядром как IPv6, совпадает с байтами метки: каждая
        десятичная группа читается как шестнадцатеричная."""
        for ip in ("5.165.208.52", "82.200.17.67", "1.2.3.4"):
            text = "fd00:1::" + ip.replace(".", ":")
            assert ipaddress.IPv6Address(text).packed == shaper.cdn_label_key(ip)

    @pytest.mark.parametrize("ip", ["2001:db8::1", "::1", "fe80::5.165.208.52"])
    def test_ipv6_gets_no_label(self, ip):
        assert shaper.cdn_label_key(ip) is None

    @pytest.mark.parametrize("ip", ["", "garbage", "999.1.1.1", None])
    def test_invalid_gets_no_label(self, ip):
        assert shaper.cdn_label_key(ip) is None


class TestParseCdnPolicy:
    def test_valid_rules(self):
        rules, skipped = shaper.parse_cdn_policy([
            {"port": 4444, "action": "shape", "rate_kbit": 1024},
            {"port": 4446, "action": "drop"},
        ])
        assert rules == {4444: ("shape", 1024), 4446: ("drop", 0)}
        assert skipped == 0

    @pytest.mark.parametrize("raw", [
        [{"port": 0, "action": "shape", "rate_kbit": 100}],
        [{"port": 65536, "action": "shape", "rate_kbit": 100}],
        [{"port": "4444; rm -rf /", "action": "shape", "rate_kbit": 100}],
        [{"port": 4444, "action": "kill", "rate_kbit": 100}],
        [{"port": 4444, "action": "shape", "rate_kbit": 0}],
        [{"port": 4444, "action": "shape", "rate_kbit": shaper.MAX_KBIT + 1}],
        [{"port": 4444, "action": "shape"}],          # shape без скорости
        [{"action": "drop"}],                          # без порта
        ["4444"],
        [None],
    ])
    def test_invalid_rules_are_skipped_and_counted(self, raw):
        rules, skipped = shaper.parse_cdn_policy(raw)
        assert rules == {} and skipped == len(raw)

    def test_duplicate_port_last_wins(self):
        rules, skipped = shaper.parse_cdn_policy([
            {"port": 4444, "action": "shape", "rate_kbit": 100},
            {"port": 4444, "action": "shape", "rate_kbit": 200},
        ])
        assert rules == {4444: ("shape", 200)} and skipped == 0

    def test_rules_are_capped_by_the_map_size(self):
        rules, skipped = shaper.parse_cdn_policy(
            [{"port": 1000 + i, "action": "shape", "rate_kbit": 100}
             for i in range(shaper.MAX_CDN_RULES + 10)]
        )
        assert len(rules) == shaper.MAX_CDN_RULES and skipped == 10

    def test_none_and_empty_mean_no_rules(self):
        assert shaper.parse_cdn_policy(None) == ({}, 0)
        assert shaper.parse_cdn_policy([]) == ({}, 0)


class TestParseCdnClients:
    def test_valid_clients(self):
        clients, skipped = shaper.parse_cdn_clients(["5.165.208.52", "82.200.17.67"])
        assert clients == {"5.165.208.52", "82.200.17.67"} and skipped == 0

    @pytest.mark.parametrize("raw", [
        ["2001:db8::1"],          # IPv6 allowlist не получает
        ["::ffff:1.2.3.4"],
        ["999.1.1.1"],
        ["1.2.3.4; reboot"],
        [""],
        [None],
        [123],
    ])
    def test_invalid_are_skipped_and_counted(self, raw):
        clients, skipped = shaper.parse_cdn_clients(raw)
        assert clients == set() and skipped == len(raw)

    def test_duplicates_are_counted(self):
        clients, skipped = shaper.parse_cdn_clients(["1.2.3.4", "1.2.3.4", "5.6.7.8"])
        assert clients == {"1.2.3.4", "5.6.7.8"} and skipped == 1

    def test_clients_are_capped_by_the_map_size(self):
        raw = [f"10.{i >> 16}.{(i >> 8) & 255}.{i & 255}" for i in range(shaper.MAX_PERSONAL + 5)]
        clients, skipped = shaper.parse_cdn_clients(raw)
        assert len(clients) == shaper.MAX_PERSONAL and skipped == 5

    def test_none_and_empty_mean_no_clients(self):
        assert shaper.parse_cdn_clients(None) == (set(), 0)
        assert shaper.parse_cdn_clients([]) == (set(), 0)


class TestCdnRuleEncoding:
    def test_layout_matches_the_bpf_struct(self):
        """struct cdn_rule — три __u64: down_rate, up_rate, action."""
        down, up, action = struct.unpack("<3Q", shaper.encode_cdn_rule("shape", 1024))
        assert (down, up, action) == (1024 * 125, 1024 * 125, shaper.CDN_ACTIONS["shape"])

    def test_drop_carries_no_rate(self):
        down, up, action = struct.unpack("<3Q", shaper.encode_cdn_rule("drop", 0))
        assert (down, up, action) == (0, 0, shaper.CDN_ACTIONS["drop"])


class TestCdnApplyScript:
    def build(self, **kw):
        args = dict(rules=RULES, clients=CLIENTS, personal={"9.9.9.9": 512})
        args.update(kw)
        return shaper.build_cdn_apply_script(**args)

    def test_cfg_has_l2_len_14_and_no_general_limit(self):
        """На lo L2-заголовок как у Ethernet, общий лимит и штрафы выключены."""
        cfg = shaper.encode_cfg(shaper.DISABLED, 14)
        assert _hex(cfg).startswith("0e 00 00")
        assert f"rws_cfg key hex 00 00 00 00 value hex {_hex(cfg)}" in self.build()

    def test_only_the_lo_pin_dir_is_used(self):
        script = self.build()
        assert shaper.CDN_PIN_DIR in script
        # Контроль: eth0-каталог не упоминается вообще
        assert shaper.PIN_DIR + "/" not in script
        assert f"mount -t bpf bpf {shaper.CDN_PIN_DIR}" in script

    def test_fq_goes_only_over_the_kernel_default_with_our_handle(self):
        lines = self.build().splitlines()
        install = next(i for i, line in enumerate(lines) if "tc qdisc replace" in line)
        assert f'root handle {shaper.CDN_ROOT_HANDLE} fq' in lines[install]
        guard = next(i for i, line in enumerate(lines) if 'elif [ "$KIND" = "noqueue" ]' in line)
        foreign = next(i for i, line in enumerate(lines) if "ERROR=$IFACE has a foreign root" in line)
        assert guard < install < foreign
        # Стоявший наш fq переустановка сохраняет
        assert any('ROOT=kept:fq' in line for line in lines)

    def test_failed_install_gives_the_root_back(self):
        lines = self.build().splitlines()
        trap = next(i for i, line in enumerate(lines) if line.startswith("trap "))
        assert 'tc qdisc del dev lo root' in lines[trap]
        assert '[ -n "$NEWROOT" ]' in lines[trap] and '[ "$RC" -ne 0 ]' in lines[trap]
        mark = next(i for i, line in enumerate(lines) if line.strip() == "NEWROOT=1")
        install = next(i for i, line in enumerate(lines) if "tc qdisc replace" in line)
        assert mark == install + 1
        # Ловушка ставится раньше, чем что-либо меняется
        first_change = next(i for i, line in enumerate(lines)
                            if i != trap and ("tc qdisc del" in line or "tc filter del" in line))
        assert trap < first_change

    def test_both_hooks_get_the_program_on_lo(self):
        script = self.build()
        assert f'egress pref {shaper.SHAPER_PREF} bpf da pinned {shaper.CDN_PIN_DIR}/progs/rws_egress' in script
        assert f'ingress pref {shaper.SHAPER_PREF} bpf da pinned {shaper.CDN_PIN_DIR}/progs/rws_ingress' in script

    def test_maps_are_configured_before_the_program_is_attached(self):
        script = self.build()
        attach = script.index("tc filter add")
        assert script.index("rws_cfg key") < attach
        assert script.index("rws_cdn_rules key") < attach
        assert script.index("rws_cdn_clients key") < attach
        assert script.index("rws_personal key") < attach

    def test_route_and_ipv6_check_come_first(self):
        lines = self.build().splitlines()
        ipv6 = next(i for i, line in enumerate(lines) if "disable_ipv6" in line)
        route = next(i for i, line in enumerate(lines) if "route replace local fd00:1::/64" in line)
        first_change = next(i for i, line in enumerate(lines) if "tc filter del" in line)
        assert ipv6 < route < first_change
        assert 'ERROR=ipv6 disabled on lo' in lines[ipv6 + 1]

    def test_reject_mode_keeps_drop_ports_out_of_the_map(self):
        """tc ingress раньше netfilter: SHOT проглотил бы SYN до REJECT."""
        script = self.build(drop_mode="reject")
        assert f"rws_cdn_rules key hex {_hex(struct.pack('<H', 4444))}" in script
        assert f"rws_cdn_rules key hex {_hex(struct.pack('<H', 4446))}" not in script

    def test_silent_mode_writes_drop_ports_with_drop_action(self):
        script = self.build(drop_mode="silent")
        drop = shaper.encode_cdn_rule("drop", 0)
        assert f"rws_cdn_rules key hex {_hex(struct.pack('<H', 4446))} value hex {_hex(drop)}" in script

    def test_foreign_filters_fail_the_install(self):
        assert "is taken by another tool\"; exit 1" in self.build()


class TestCdnUpdateScript:
    def test_missing_pins_ask_for_a_full_reload(self):
        script = shaper.build_cdn_update_script({}, [], set(), set())
        assert 'RELOAD=1' in script
        assert f"exit {shaper.RELOAD_EXIT}" in script

    def test_only_map_updates_and_deletions(self):
        script = shaper.build_cdn_update_script(
            rules_set={4445: ("shape", 2048)}, rules_del=[4444],
            clients_set={"1.2.3.4"}, clients_del={"5.6.7.8"},
            personal_set={"9.9.9.9": 512}, personal_del=["8.8.8.8"],
        )
        for line in script.splitlines():
            if "bpftool" in line:
                assert " map update " in line or " map delete " in line
        # Никаких qdisc, фильтров и перезагрузки программы
        assert "tc " not in script and "loadall" not in script
        assert f"rws_cdn_rules key hex {_hex(struct.pack('<H', 4445))}" in script
        assert f"rws_cdn_rules key hex {_hex(struct.pack('<H', 4444))} 2>/dev/null" in script
        assert f"rws_cdn_clients key hex {_hex(shaper.cdn_label_key('1.2.3.4'))}" in script
        assert f"rws_cdn_clients key hex {_hex(shaper.cdn_label_key('5.6.7.8'))} 2>/dev/null" in script
        assert f"rws_personal key hex {_hex(shaper.cdn_label_key('9.9.9.9'))}" in script
        assert f"rws_personal key hex {_hex(shaper.cdn_label_key('8.8.8.8'))} 2>/dev/null" in script

    def test_reject_mode_removes_newly_dropped_ports(self):
        """Порт стал drop — в режиме reject его записи в карте быть не должно."""
        script = shaper.build_cdn_update_script(
            rules_set={4444: ("drop", 0)}, rules_del=[], clients_set=set(), clients_del=set(),
            drop_mode="reject",
        )
        assert f"rws_cdn_rules key hex {_hex(struct.pack('<H', 4444))} 2>/dev/null" in script
        assert "map update pinned" not in script.replace("rws_personal", "").replace("rws_cdn_clients", "")


class TestCdnDisableScript:
    def test_foreign_filters_do_not_fail_the_removal(self):
        script = shaper.build_cdn_disable_script()
        assert 'echo "FOREIGN=$HOOK"' in script
        assert "exit 1 ;;" not in script

    def test_root_is_removed_only_when_it_carries_our_mark(self):
        lines = shaper.build_cdn_disable_script().splitlines()
        removal = next(i for i, line in enumerate(lines) if 'tc qdisc del dev "$IFACE" root' in line)
        assert f'= "{shaper.CDN_ROOT_HANDLE}" ]' in lines[removal - 1]

    def test_clsact_is_removed_only_when_nothing_else_is_on_it(self):
        lines = shaper.build_cdn_disable_script().splitlines()
        removal = next(i for i, line in enumerate(lines) if 'tc qdisc del dev "$IFACE" clsact' in line)
        guard = lines[removal - 1]
        assert '"$HAD"' in guard and "egress" in guard and "ingress" in guard

    def test_umount_only_our_pin_dir(self):
        script = shaper.build_cdn_disable_script()
        assert f"umount {shaper.CDN_PIN_DIR}" in script
        assert f"umount {shaper.PIN_DIR}\n" not in script + "\n"


class TestCdnPersonalUpdateScript:
    def test_missing_pins_are_skipped_not_reloaded(self):
        """CDN не установлен — лимиты подождут полной установки политики."""
        script = shaper.build_cdn_personal_update_script({"9.9.9.9": 512}, [])
        assert 'SKIP=1' in script and "RELOAD" not in script

    def test_updates_and_deletions(self):
        script = shaper.build_cdn_personal_update_script({"9.9.9.9": 512}, ["8.8.8.8"])
        assert f"rws_personal key hex {_hex(shaper.cdn_label_key('9.9.9.9'))} value hex" in script
        assert f"rws_personal key hex {_hex(shaper.cdn_label_key('8.8.8.8'))} 2>/dev/null" in script


@pytest.mark.parametrize("script", [
    shaper.build_cdn_apply_script(RULES, CLIENTS, {"9.9.9.9": 512}),
    shaper.build_cdn_apply_script(RULES, CLIENTS, {"9.9.9.9": 512}, drop_mode="silent"),
    shaper.build_cdn_update_script({4445: ("shape", 2048)}, [4444], {"1.2.3.4"}, {"5.6.7.8"},
                                   {"9.9.9.9": 512}, ["8.8.8.8"]),
    shaper.build_cdn_update_script({}, [], set(), set()),
    shaper.build_cdn_disable_script(),
    shaper.build_cdn_personal_update_script({"9.9.9.9": 512}, ["8.8.8.8"]),
    shaper.build_cdn_drop_apply_script({("1.2.3.4", 4446), ("5.6.7.8", 4446)}),
    shaper.build_cdn_drop_apply_script({("1.2.3.4", 4446)}, plain=True),
    shaper.build_cdn_drop_update_script({("1.2.3.4", 4446)}, {("9.9.9.9", 4446)}),
    shaper.build_cdn_drop_update_script({("1.2.3.4", 4446)}, {("9.9.9.9", 4446)}, plain=True),
    shaper.build_cdn_drop_disable_script(),
    shaper.build_cdn_drop_disable_script({("1.2.3.4", 4446)}, plain=True),
    shaper.build_cdn_drop_ensure_script(),
    CommandRunner._build_blocklist_script(["1.2.3.4/32"], ["2001:db8::1/128"], "reject"),
])
def test_cdn_scripts_are_valid_posix_shell(script):
    """В контейнере агента скрипт исполняет /bin/sh — у Debian это dash."""
    sh = shutil.which("dash") or shutil.which("sh")
    if not sh:
        pytest.skip("no POSIX shell to check the syntax with")
    result = subprocess.run([sh, "-n"], input=script.encode(), capture_output=True)
    assert result.returncode == 0, result.stderr.decode(errors="replace")


class TestClockModel:
    """Исполняемая спецификация инвариантов часов I1–I3 (приложение B ТЗ).

    Дефект 1.9.0 — запись down_last до проверки горизонта: отброшенный пакет
    всё равно сдвигал часы, TCP повторял отброшенное, и часы уходили на сотни
    секунд вперёд при двухсекундном горизонте.
    """

    NS = 10**9

    @staticmethod
    def run(fixed, rate=128000, horizon=2 * 10**9, pkt=65536, offered_Bps=6_500_000, secs=30):
        """Перегрузка secs секунд, затем клиент затихает.
        Возвращает (часы вперёд к концу теста, через сколько секунд пройдёт пинг)."""
        now = 0
        down_last = 0
        gap = int(pkt * TestClockModel.NS / offered_Bps)

        def step(now):
            nonlocal down_last
            t = now
            cand = max(down_last + pkt * TestClockModel.NS // rate, t)
            if not fixed:
                down_last = cand                    # дефект: запись ДО проверки горизонта
            if cand <= t:
                if fixed:
                    down_last = min(cand, now + horizon)
                return
            if cand - now >= horizon:
                return                              # пакет отброшен
            if fixed:
                down_last = cand                    # правильно: запись ПОСЛЕ проверки

        while now < secs * TestClockModel.NS:
            step(now)
            now += gap
        ahead = (down_last - now) / TestClockModel.NS
        probe = now
        waited = 0
        while waited < 2000:
            probe += TestClockModel.NS
            waited += 1
            cand = max(down_last + 1500 * TestClockModel.NS // rate, probe)
            if cand - probe < horizon:
                break
        return ahead, waited

    def test_broken_clock_runs_hundreds_of_seconds_ahead(self):
        ahead, _ = self.run(False)
        assert ahead > 1000

    def test_invariants_keep_the_clock_within_the_horizon(self):
        ahead, waited = self.run(True)
        assert ahead <= 2 and waited <= 2


CDN_MSG = {
    "type": "set_cdn_policy",
    "command_id": "cdn_policy",
    "rules": [{"port": 4444, "action": "shape", "rate_kbit": 1024}],
    "clients": ["1.2.3.4"],
}


def cdn_runner(outputs=("ACTIVE=1", 0), drop_mode="reject", shell=("ACTIVE=1", 0)):
    r = CommandRunner.__new__(CommandRunner)
    r._settings = MagicMock(host_mode=False, cdn_drop_mode=drop_mode,
                            cdn_drop_plain_rules=False, block_action="drop")
    r._shaper_general = shaper.DISABLED
    r._shaper_personal = {}
    r._shaper_loaded = False
    r._shaper_state = None
    r._cdn_rules = {}
    r._cdn_clients = set()
    r._cdn_loaded = False
    r._cdn_cleared = False
    r._cdn_drop_pairs = set()
    r._cdn_drop_applied = False
    r._cdn_drop_cleaned = False
    if isinstance(outputs, list):
        r._run_hostnet = AsyncMock(side_effect=outputs)
    else:
        r._run_hostnet = AsyncMock(return_value=outputs)
    if isinstance(shell, list):
        r._run_shell = AsyncMock(side_effect=shell)
    else:
        r._run_shell = AsyncMock(return_value=shell)
    r._send = AsyncMock()
    return r


class TestCdnCommand:
    def test_command_is_allowed(self):
        assert "set_cdn_policy" in ALLOWED_COMMAND_TYPES

    @pytest.mark.asyncio
    async def test_apply_installs_and_answers_with_state(self):
        r = cdn_runner()
        await r._set_cdn_policy(dict(CDN_MSG))

        script = r._run_hostnet.await_args.args[0]
        assert "bpftool prog loadall" in script
        assert "fd00:1::/64" in script
        reply = r._send.await_args.args[0]
        assert reply["status"] == "completed"
        state = json.loads(reply["output"])
        assert state["active"] is True and state["rules"] == 1 and state["clients"] == 1

    @pytest.mark.asyncio
    async def test_rules_without_clients_are_kept(self):
        r = cdn_runner()
        await r._set_cdn_policy({**CDN_MSG, "clients": []})

        assert r._run_hostnet.await_count == 1
        assert r._cdn_rules == {4444: ("shape", 1024)}
        assert r._cdn_clients == set()
        state = json.loads(r._send.await_args.args[0]["output"])
        assert state["active"] is False and state["rules"] == 1 and state["clients"] == 0

    @pytest.mark.asyncio
    async def test_same_policy_does_nothing(self):
        """Панель шлёт политику каждый тик; переустановка сбросила бы
        состояния клиентов в картах."""
        r = cdn_runner()
        await r._set_cdn_policy(dict(CDN_MSG))
        await r._set_cdn_policy(dict(CDN_MSG))

        assert r._run_hostnet.await_count == 1
        state = json.loads(r._send.await_args.args[0]["output"])
        assert state["unchanged"] is True

    @pytest.mark.asyncio
    async def test_changed_policy_is_applied_incrementally(self):
        r = cdn_runner()
        await r._set_cdn_policy(dict(CDN_MSG))
        changed = dict(CDN_MSG, rules=[*CDN_MSG["rules"],
                                       {"port": 4445, "action": "shape", "rate_kbit": 2048}])
        await r._set_cdn_policy(changed)

        assert r._run_hostnet.await_count == 2
        script = r._run_hostnet.await_args.args[0]
        assert "loadall" not in script
        assert "map update" in script and "tc " not in script

    @pytest.mark.asyncio
    async def test_lost_pins_trigger_a_full_install(self):
        r = cdn_runner([("ACTIVE=1", 0), ("RELOAD=1", shaper.RELOAD_EXIT), ("ACTIVE=1", 0)])
        await r._set_cdn_policy(dict(CDN_MSG))
        changed = dict(CDN_MSG, clients=["1.2.3.4", "5.6.7.8"])
        await r._set_cdn_policy(changed)

        assert r._run_hostnet.await_count == 3
        assert "loadall" in r._run_hostnet.await_args.args[0]

    @pytest.mark.asyncio
    async def test_failed_install_is_redone_fully(self):
        r = cdn_runner(("ERROR=boom", 1))
        await r._set_cdn_policy(dict(CDN_MSG))
        await r._set_cdn_policy(dict(CDN_MSG))

        assert r._run_hostnet.await_count == 2
        for call in r._run_hostnet.await_args_list:
            assert "loadall" in call.args[0]
        reply = r._send.await_args.args[0]
        assert reply["status"] == "error"
        assert json.loads(reply["output"])["error"].startswith("CDN: ")

    @pytest.mark.asyncio
    async def test_empty_policy_disables_once(self):
        r = cdn_runner()
        empty = {**CDN_MSG, "rules": [], "clients": []}
        await r._set_cdn_policy(dict(empty))
        await r._set_cdn_policy(dict(empty))

        # Первый пустой тик снимает установку, повторные — no-op
        assert r._run_hostnet.await_count == 1
        script = r._run_hostnet.await_args.args[0]
        assert "umount" in script and "loadall" not in script
        state = json.loads(r._send.await_args.args[0]["output"])
        assert state["unchanged"] is True and state["active"] is False

    @pytest.mark.asyncio
    async def test_lo_failure_does_not_change_the_eth0_result(self):
        """sync_throttled_ips: сбой зеркала на lo помечается CDN:, но
        персональные лимиты на eth0 считаются применёнными."""
        r = cdn_runner([("UPDATED=1", 0), ("boom", 1)])
        r._shaper_loaded = True
        r._cdn_loaded = True
        await r._sync_throttled_ips({
            "type": "sync_throttled_ips", "command_id": "throttle",
            "rules": [{"ip": "9.9.9.9", "rate_kbit": 512}],
        })

        reply = r._send.await_args.args[0]
        assert reply["status"] == "completed"
        assert "CDN:" in reply["output"]

    @pytest.mark.asyncio
    async def test_throttled_ipv4_is_mirrored_to_lo_as_label(self):
        r = cdn_runner([("UPDATED=1", 0), ("UPDATED=1", 0)])
        r._shaper_loaded = True
        r._cdn_loaded = True
        await r._sync_throttled_ips({
            "type": "sync_throttled_ips", "command_id": "throttle",
            "rules": [{"ip": "9.9.9.9", "rate_kbit": 512},
                      {"ip": "2001:db8::1", "rate_kbit": 512}],
        })

        assert r._run_hostnet.await_count == 2
        lo_script = r._run_hostnet.await_args.args[0]
        assert f"rws_personal key hex {_hex(shaper.cdn_label_key('9.9.9.9'))}" in lo_script
        # IPv6-записи на lo не транслируются
        assert lo_script.count("map update") == 1


DROP_MSG = {
    "type": "set_cdn_policy",
    "command_id": "cdn_policy",
    "rules": [{"port": 4444, "action": "shape", "rate_kbit": 1024},
              {"port": 4446, "action": "drop"}],
    "clients": ["1.2.3.4", "5.6.7.8"],
}


class TestCdnDropScripts:
    PAIRS = {("1.2.3.4", 4446), ("5.6.7.8", 4446)}

    def test_ipset_type_and_family(self):
        script = shaper.build_cdn_drop_apply_script(self.PAIRS)
        assert f"ipset create {shaper.CDN_DROP_SET} hash:ip,port family inet6 -exist" in script

    def test_full_set_is_replaced_atomically(self):
        lines = shaper.build_cdn_drop_apply_script(self.PAIRS).splitlines()
        tmp = f"{shaper.CDN_DROP_SET}-tmp"
        flush = next(i for i, line in enumerate(lines) if f"ipset flush {tmp}" in line)
        swap = next(i for i, line in enumerate(lines) if f"ipset swap {tmp} " in line)
        destroy = next(i for i, line in enumerate(lines) if f"ipset destroy {tmp}" in line)
        adds = [i for i, line in enumerate(lines) if f"ipset add {tmp} " in line]
        assert len(adds) == 2 and all(flush < i < swap < destroy for i in adds)

    def test_elements_are_label_port_pairs(self):
        script = shaper.build_cdn_drop_apply_script(self.PAIRS)
        for ip in ("1.2.3.4", "5.6.7.8"):
            label = shaper.cdn_label_text(ip)
            assert f"ipset add {shaper.CDN_DROP_SET}-tmp {label},tcp:4446 -exist" in script

    def test_rule_is_checked_and_sits_first(self):
        script = shaper.build_cdn_drop_apply_script(self.PAIRS)
        assert "ip6tables -C INPUT $RULE" in script
        assert "ip6tables -I INPUT 1 $RULE" in script
        assert "--match-set rws-cdn-drop src,dst -j REJECT --reject-with tcp-reset" in script
        # ufw принимает весь lo раньше: после reload позицию проверяем и чиним
        assert "ip6tables -S INPUT" in script and "sed -n '2p'" in script
        assert "ip6tables -D INPUT $RULE && ip6tables -I INPUT 1 $RULE" in script

    def test_disable_removes_the_rule_and_the_set(self):
        script = shaper.build_cdn_drop_disable_script()
        assert "ip6tables -D INPUT" in script
        assert f"ipset destroy {shaper.CDN_DROP_SET}" in script

    def test_foreign_rules_are_never_touched(self):
        for script in (shaper.build_cdn_drop_apply_script(self.PAIRS),
                       shaper.build_cdn_drop_update_script(self.PAIRS, set()),
                       shaper.build_cdn_drop_disable_script()):
            for line in script.splitlines():
                if "ip6tables -D" in line or "ip6tables -C" in line or "ip6tables -I" in line:
                    # Только своё: набор rws-cdn-drop, правило $RULE из него
                    # или точное правило пары (метка, порт)
                    assert ("rws-cdn-drop" in line or "fd00:1::" in line
                            or "$RULE" in line)
                assert "flush" not in line or "rws-cdn-drop-tmp" in line
                assert "INPUT -j" not in line  # чужие цепочки не чистим

    def test_update_uses_exist_flags(self):
        added, removed = {("1.2.3.4", 4446)}, {("9.9.9.9", 4446)}
        script = shaper.build_cdn_drop_update_script(added, removed)
        label_add = shaper.cdn_label_text("1.2.3.4")
        label_del = shaper.cdn_label_text("9.9.9.9")
        assert f"ipset add {shaper.CDN_DROP_SET} {label_add},tcp:4446 -exist" in script
        assert f"ipset del {shaper.CDN_DROP_SET} {label_del},tcp:4446 -exist" in script

    def test_missing_tools_fail_loudly_on_apply_and_update(self):
        for script in (shaper.build_cdn_drop_apply_script(self.PAIRS),
                       shaper.build_cdn_drop_update_script(self.PAIRS, set())):
            assert 'ERROR=no ipset/ip6tables' in script
        # Снятие молча мирится с отсутствием бинарников
        assert "ERROR=" not in shaper.build_cdn_drop_disable_script()

    def test_ensure_repositions_without_side_effects(self):
        script = shaper.build_cdn_drop_ensure_script()
        assert "ipset list rws-cdn-drop" in script
        assert "ip6tables -C INPUT $RULE" in script
        assert "ip6tables -I INPUT 1 $RULE" in script
        # Ничего не создаёт и не удаляет — только проверка и перестановка
        assert "ipset create" not in script and "ipset destroy" not in script
        assert "ipset add" not in script and "ipset del" not in script

    def test_plain_mode_writes_a_rule_per_pair(self):
        script = shaper.build_cdn_drop_apply_script(self.PAIRS, plain=True)
        # ipset не используется (упоминание в тексте ошибки не в счёт)
        assert not [line for line in script.splitlines()
                    if line.strip().startswith("ipset ")]
        for ip in ("1.2.3.4", "5.6.7.8"):
            label = shaper.cdn_label_text(ip)
            rule = (f"-i lo -s {label} -p tcp --dport 4446 "
                    f"-j REJECT --reject-with tcp-reset")
            assert f"ip6tables -C INPUT {rule}" in script
            assert f"ip6tables -I INPUT 1 {rule}" in script

    def test_plain_disable_removes_pair_rules(self):
        script = shaper.build_cdn_drop_disable_script(self.PAIRS, plain=True)
        for ip in ("1.2.3.4", "5.6.7.8"):
            label = shaper.cdn_label_text(ip)
            assert (f"ip6tables -D INPUT -i lo -s {label} -p tcp --dport 4446 "
                    f"-j REJECT --reject-with tcp-reset") in script


class TestCdnDropCommand:
    @pytest.mark.asyncio
    async def test_reject_mode_applies_drop_pairs_via_host_shell(self):
        r = cdn_runner()
        await r._set_cdn_policy(dict(DROP_MSG))

        r._run_shell.assert_awaited_once()
        script = r._run_shell.await_args.args[0]
        assert "ipset create rws-cdn-drop" in script
        # Пары только для drop-порта; shape-порт в набор не попадает
        assert script.count("tcp:4446") == 2
        assert "tcp:4444" not in script
        reply = r._send.await_args.args[0]
        assert reply["status"] == "completed"

    @pytest.mark.asyncio
    async def test_drop_failure_keeps_the_shaping_result(self):
        """Сбой drop-части не ломает шейпинг: статус completed, заметка CDN-DROP:"""
        r = cdn_runner(shell=("ERROR=no ipset/ip6tables", 1))
        await r._set_cdn_policy(dict(DROP_MSG))

        reply = r._send.await_args.args[0]
        assert reply["status"] == "completed"
        state = json.loads(reply["output"])
        assert state["active"] is True
        assert state["drop_error"] == "CDN-DROP: нет ipset/ip6tables"

    @pytest.mark.asyncio
    async def test_silent_mode_goes_to_bpf_and_skips_the_shell(self):
        r = cdn_runner(drop_mode="silent")
        r._cdn_drop_cleaned = True  # очистка остатков уже проходила
        await r._set_cdn_policy(dict(DROP_MSG))

        r._run_shell.assert_not_awaited()
        bpf_script = r._run_hostnet.await_args.args[0]
        drop = shaper.encode_cdn_rule("drop", 0)
        assert f"rws_cdn_rules key hex {_hex(struct.pack('<H', 4446))} value hex {_hex(drop)}" in bpf_script

    @pytest.mark.asyncio
    async def test_first_silent_apply_cleans_reject_leftovers(self):
        """Режим сменили на silent: остатки reject снимаются один раз."""
        r = cdn_runner(drop_mode="silent")
        await r._set_cdn_policy(dict(DROP_MSG))

        r._run_shell.assert_awaited_once()
        cleanup = r._run_shell.await_args.args[0]
        assert "ipset destroy rws-cdn-drop" in cleanup

    @pytest.mark.asyncio
    async def test_empty_policy_removes_drop_once(self):
        r = cdn_runner()
        await r._set_cdn_policy(dict(DROP_MSG))
        await r._set_cdn_policy({**DROP_MSG, "rules": [], "clients": []})

        assert r._run_shell.await_count == 2
        disable = r._run_shell.await_args.args[0]
        assert "ipset destroy rws-cdn-drop" in disable

    @pytest.mark.asyncio
    async def test_new_client_is_added_incrementally(self):
        r = cdn_runner()
        await r._set_cdn_policy(dict(DROP_MSG))
        changed = dict(DROP_MSG, clients=[*DROP_MSG["clients"], "9.9.9.9"])
        await r._set_cdn_policy(changed)

        assert r._run_shell.await_count == 2
        update = r._run_shell.await_args.args[0]
        label = shaper.cdn_label_text("9.9.9.9")
        assert f"ipset add rws-cdn-drop {label},tcp:4446 -exist" in update
        assert "ipset del" not in update


class TestBlocklistReject:
    V4 = ["1.2.3.4/32"]
    V6 = ["2001:db8::1/128"]

    def test_default_action_has_no_reject(self):
        script = CommandRunner._build_blocklist_script(self.V4, self.V6)
        assert "REJECT" not in script

    def test_reject_comes_before_drop(self):
        """Тихий DROP остаётся для остальных протоколов; TCP получает RST."""
        script = CommandRunner._build_blocklist_script(self.V4, self.V6, "reject")
        for line in script.splitlines():
            assert "REJECT" not in line or "-p tcp" in line
        # В ipset-ветке REJECT перед DROP (оба на позиции 1, REJECT позже вставлен)
        ipset_reject = script.index("-m set --match-set remnawave-block src -j REJECT")
        ipset_drop = script.index("-m set --match-set remnawave-block src -j DROP")
        assert ipset_reject > ipset_drop
        # В цепочке на адрес: REJECT той же строки стоит раньше DROP
        for line in script.splitlines():
            if "REMNAWAVE-BLOCK -s" in line and "REJECT" in line:
                assert "-p tcp" in line
        chain_reject = script.index("REMNAWAVE-BLOCK -s 1.2.3.4/32 -p tcp -j REJECT")
        chain_drop = script.index("REMNAWAVE-BLOCK -s 1.2.3.4/32 -j DROP")
        assert chain_reject < chain_drop
        # IPv6 тоже
        assert "ip6tables -A REMNAWAVE-BLOCK -s 2001:db8::1/128 -p tcp -j REJECT" in script
