// SPDX-License-Identifier: (GPL-2.0-only OR MIT)
/*
 * Шейпер клиентов ноды: свой потолок скорости на каждый адрес клиента.
 *
 * Скачивание (выход интерфейса) режется по EDT: программа назначает пакету
 * время отправки, а fq в корне его выдерживает. Пакет не клонируется и не
 * уходит в другое устройство, поэтому TCP на ноде видит обычное обратное
 * давление, а не потери.
 *
 * Отдача (вход интерфейса) режется полисером: сверх нормы пакеты
 * отбрасываются, и TCP на стороне клиента притормаживает сам — входящий
 * пакет придержать негде.
 *
 * В счёт идёт только трафик клиентов — пакеты на портах inbound'ов ноды
 * (карта rws_ports): на выходе по порту источника, на входе по порту
 * назначения. Собственные соединения ноды в интернет сюда не попадают,
 * иначе потолок достался бы адресам сайтов, а не клиентам.
 *
 * Режим штрафа: если клиент за скользящее окно прокачал больше порога (обе
 * стороны вместе), на заданное время его скорость падает до штрафной.
 *
 * Персональный лимит (мягкая блокировка юзера) живёт в карте rws_personal
 * по адресу клиента и от портов не зависит: урезанный клиент режется на
 * любой ноде, даже там, где общий шейпер выключен. Действует меньший из
 * потолков — общего, персонального и штрафного; 0 значит «без лимита».
 *
 * CDN-политика (та же программа на lo): клиенты за CDN видны ядру только
 * по адресу-метке fd00:1::…, который nginx назначает соединению с Xray.
 * Правила живут в rws_cdn_rules по порту инбаунда, allowlist — в
 * rws_cdn_clients по метке, состояние — в rws_cdn_states по паре
 * (метка, порт). CDN-лимит действует, когда на порт пакета есть правило
 * и метка клиента есть в allowlist; с персональным лимитом считаются обе
 * корзины, пакет ждёт более позднее из двух времён.
 *
 * Часы клиента (down_last / up_next) подчиняются инвариантам I1–I5:
 * отброшенный пакет часы не двигает, записываемое значение не дальше
 * горизонта, отравленное состояние лечится само. Без этого отброшенные
 * пакеты TCP-повторов уводили часы на сотни секунд вперёд и клиент
 * оказывался отрезан надолго.
 *
 * Пропущенный пакет получает вердикт TC_ACT_UNSPEC, а не TC_ACT_OK: так
 * проверка идёт дальше, и фильтры других сервисов на этом же хуке работают.
 */
#include <linux/bpf.h>
#include <linux/pkt_cls.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define NSEC_PER_SEC 1000000000ULL

/* Без барьера clang сворачивает «нет персонального и порт не наш» в ИЛИ двух
 * указателей, а верификатор такое запрещает: pointer |= pointer prohibited. */
#ifndef barrier_var
#define barrier_var(var) asm volatile("" : "+r"(var))
#endif

/* Раскладку полей повторяет src/shaper.py (struct.pack) — менять вместе. */
struct shaper_cfg {
	__u64 l2_len;          /* 14 — Ethernet, 0 — L3-интерфейс без заголовка */
	__u64 down_rate;       /* байт/с на клиента, 0 — без потолка */
	__u64 up_rate;         /* байт/с на клиента, 0 — без потолка */
	__u64 horizon_ns;      /* дальше этого срока пакет не откладываем, а отбрасываем */
	__u64 burst_ns;        /* запас полисера на входе */
	__u64 pen_bytes;       /* порог окна; 0 — штраф выключен */
	__u64 pen_window_ns;
	__u64 pen_rate;        /* байт/с под штрафом */
	__u64 pen_duration_ns;
};

/* Адрес клиента: IPv6 как есть, IPv4 в виде ::ffff:a.b.c.d. */
struct client_key {
	__u32 addr[4];
};

struct client_state {
	__u64 down_last;       /* время ухода последнего пакета к клиенту */
	__u64 up_next;         /* виртуальные часы полисера отдачи */
	__u64 win_start;
	__u64 win_bytes;
	__u64 prev_bytes;      /* сколько набрал в предыдущем окне — для скользящей оценки */
	__u64 pen_until;
};

struct shaper_stats {
	__u64 delayed;         /* пакетов скачивания, придержанных до срока */
	__u64 dropped_down;
	__u64 dropped_up;
	__u64 penalties;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct shaper_cfg);
} rws_cfg SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, __u16);
	__type(value, __u8);
} rws_ports SEC(".maps");

/* Персональный лимит: байт/с в каждую сторону, 0 — без лимита. Раскладку
 * повторяет src/shaper.py (struct.pack) — менять вместе. */
struct personal_limit {
	__u64 down_rate;
	__u64 up_rate;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, struct client_key);
	__type(value, struct personal_limit);
} rws_personal SEC(".maps");

/* Кого оштрафовали: агент раз в минуту забирает отсюда события для панели.
 * Раскладку повторяет src/shaper.py — менять вместе. */
struct penalty_event {
	__u64 start_ns;        /* bpf_ktime_get_ns, CLOCK_MONOTONIC */
	__u64 until_ns;
	__u64 bytes;           /* оценка за скользящее окно к моменту штрафа */
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, struct client_key);
	__type(value, struct penalty_event);
} rws_penalties SEC(".maps");

/* LRU: клиенты уходят и приходят, место освобождается само. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct client_key);
	__type(value, struct client_state);
} rws_clients SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct shaper_stats);
} rws_stats SEC(".maps");

/* ── CDN-политика (та же программа, но на lo) ───────────────────── */

#define CDN_SHAPE 1
#define CDN_DROP  2

/* Правило на порт инбаунда: байт/с в каждую сторону и действие.
 * Раскладку повторяет src/shaper.py (struct.pack '<3Q') — менять вместе. */
struct cdn_rule {
	__u64 down_rate;
	__u64 up_rate;
	__u64 action;          /* CDN_SHAPE или CDN_DROP */
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, __u16);          /* порт инбаунда */
	__type(value, struct cdn_rule);
} rws_cdn_rules SEC(".maps");

/* Allowlist: метка клиента fd00:1::… есть → клиента ограничиваем. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, struct client_key);
	__type(value, __u8);
} rws_cdn_clients SEC(".maps");

/* Состояние CDN-корзины по паре (метка, порт): инбаунды с разными
 * лимитами не делят один бюджет. LRU — состояния чистятся сами. */
struct cdn_state_key {
	__u32 addr[4];
	__u16 port;
	__u16 pad;
};

struct cdn_state {
	__u64 down_last;
	__u64 up_next;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct cdn_state_key);
	__type(value, struct cdn_state);
} rws_cdn_states SEC(".maps");

enum { ST_DELAYED, ST_DROPPED_DOWN, ST_DROPPED_UP, ST_PENALTIES };

static __always_inline void stat_inc(int which)
{
	__u32 zero = 0;
	struct shaper_stats *s = bpf_map_lookup_elem(&rws_stats, &zero);

	if (!s)
		return;
	if (which == ST_DELAYED)
		s->delayed++;
	else if (which == ST_DROPPED_DOWN)
		s->dropped_down++;
	else if (which == ST_DROPPED_UP)
		s->dropped_up++;
	else
		s->penalties++;
}

/* Адрес клиента и порт ноды из пакета. egress: клиент — получатель. */
static __always_inline int parse(struct __sk_buff *skb, __u32 l2, int egress,
				 struct client_key *key, __u16 *port)
{
	__u16 ports[2];

	if (skb->protocol == bpf_htons(ETH_P_IP)) {
		struct iphdr ip;
		__u32 ihl;

		if (bpf_skb_load_bytes(skb, l2, &ip, sizeof(ip)))
			return 0;
		if (ip.protocol != IPPROTO_TCP && ip.protocol != IPPROTO_UDP)
			return 0;
		/* У фрагментов, кроме первого, заголовка с портами нет */
		if (ip.frag_off & bpf_htons(0x1fff))
			return 0;
		ihl = ip.ihl * 4;
		if (ihl < sizeof(ip))
			return 0;
		if (bpf_skb_load_bytes(skb, l2 + ihl, ports, sizeof(ports)))
			return 0;
		key->addr[2] = bpf_htonl(0xffff);
		key->addr[3] = egress ? ip.daddr : ip.saddr;
	} else if (skb->protocol == bpf_htons(ETH_P_IPV6)) {
		struct ipv6hdr ip6;
		__u32 l4_off;

		if (bpf_skb_load_bytes(skb, l2, &ip6, sizeof(ip6)))
			return 0;
		l4_off = l2 + sizeof(ip6);
		if (ip6.nexthdr == IPPROTO_TCP || ip6.nexthdr == IPPROTO_UDP) {
			/* обычный пакет */
		} else if (ip6.nexthdr == 0) {
			/* BIG TCP на IPv6: GSO-суперпакет >64 КБ оформлен как
			 * jumbogram — Hop-by-Hop с опцией Jumbo Payload (RFC 2675),
			 * L4-заголовок лежит за HBH. Без разбора HBH такие пакеты
			 * уходили мимо шейпинга, а это до двух третей байтов. */
			struct { __u8 nexthdr; __u8 hdrlen; } hbh;

			if (bpf_skb_load_bytes(skb, l4_off, &hbh, sizeof(hbh)))
				return 0;
			if (hbh.nexthdr != IPPROTO_TCP && hbh.nexthdr != IPPROTO_UDP)
				return 0;
			if (hbh.hdrlen > 8)
				return 0;
			l4_off += ((__u32)hbh.hdrlen + 1) * 8;
		} else {
			/* Прочие цепочки расширенных заголовков не разбираем:
			 * клиентский TCP/UDP идёт без них */
			return 0;
		}
		if (bpf_skb_load_bytes(skb, l4_off, ports, sizeof(ports)))
			return 0;
		if (egress)
			__builtin_memcpy(key->addr, ip6.daddr.in6_u.u6_addr32, sizeof(key->addr));
		else
			__builtin_memcpy(key->addr, ip6.saddr.in6_u.u6_addr32, sizeof(key->addr));
	} else {
		return 0;
	}

	*port = bpf_ntohs(egress ? ports[0] : ports[1]);
	return 1;
}

static __always_inline struct client_state *client(struct client_key *key, __u64 now)
{
	struct client_state *st = bpf_map_lookup_elem(&rws_clients, key);
	struct client_state fresh = {};

	if (st)
		return st;
	fresh.win_start = now;
	bpf_map_update_elem(&rws_clients, key, &fresh, BPF_NOEXIST);
	return bpf_map_lookup_elem(&rws_clients, key);
}

/* Состояние CDN-корзины; записи начинаются с «сейчас», чтобы новый клиент
 * не получил ни долга, ни лишнего бюджета. */
static __always_inline struct cdn_state *cdn_client_state(struct cdn_state_key *key, __u64 now)
{
	struct cdn_state *st = bpf_map_lookup_elem(&rws_cdn_states, key);
	struct cdn_state fresh = {};

	if (st)
		return st;
	fresh.down_last = now;
	fresh.up_next = now;
	bpf_map_update_elem(&rws_cdn_states, key, &fresh, BPF_NOEXIST);
	return bpf_map_lookup_elem(&rws_cdn_states, key);
}

/* Меньший из двух потолков; 0 — «без лимита» и в сравнении не участвует. */
static __always_inline __u64 min_rate(__u64 a, __u64 b)
{
	if (!a)
		return b;
	if (!b)
		return a;
	return a < b ? a : b;
}

/*
 * Действующий потолок для пакета; 0 — не резать. Штраф считается только по
 * трафику на портах общего шейпера: это его режим, а не часть мягкой блокировки.
 */
static __always_inline __u64 pick_rate(const struct shaper_cfg *cfg, struct client_state *st,
				       struct client_key *key, __u64 now, __u32 len,
				       __u64 general, __u64 personal, int on_port)
{
	struct penalty_event ev = {};
	__u64 window, elapsed, total;
	__u64 rate = min_rate(general, personal);

	if (!on_port || !cfg->pen_bytes)
		return rate;
	if (st->pen_until > now)
		return min_rate(rate, cfg->pen_rate);

	window = cfg->pen_window_ns;
	elapsed = now - st->win_start;
	if (elapsed >= window) {
		/* Окна идут встык: только что закончившееся становится предыдущим.
		 * Простой дольше окна — прошлого нет. */
		if (elapsed < 2 * window) {
			st->prev_bytes = st->win_bytes;
			st->win_start += window;
		} else {
			st->prev_bytes = 0;
			st->win_start = now;
		}
		st->win_bytes = 0;
		elapsed = now - st->win_start;
	}
	__sync_fetch_and_add(&st->win_bytes, len);

	/*
	 * Скользящее окно: к текущему добавляется доля предыдущего, которая ещё
	 * попадает в последние window наносекунд. Без этого на стыке двух окон
	 * можно было прокачать почти двойной порог. Считаем в КиБ и ~мс, чтобы
	 * произведение не переполнило 64 бита на суточном окне.
	 */
	total = st->win_bytes;
	if (st->prev_bytes && (window >> 20))
		total += (((st->prev_bytes >> 10) * ((window - elapsed) >> 20)) / (window >> 20)) << 10;

	if (total > cfg->pen_bytes) {
		st->pen_until = now + cfg->pen_duration_ns;
		ev.start_ns = now;
		ev.until_ns = st->pen_until;
		ev.bytes = total;
		bpf_map_update_elem(&rws_penalties, key, &ev, BPF_ANY);
		st->win_start = now;
		st->win_bytes = 0;
		st->prev_bytes = 0;
		stat_inc(ST_PENALTIES);
		return min_rate(rate, cfg->pen_rate);
	}
	return rate;
}

SEC("tc")
int rws_egress(struct __sk_buff *skb)
{
	struct personal_limit *personal;
	struct cdn_rule *cdn;
	struct cdn_state *cdn_st = NULL;
	struct cdn_state_key ckey = {};
	struct client_key key = {};
	struct client_state *st;
	struct shaper_cfg *cfg;
	__u64 now, rate, cdn_rate, t, t_next, base_next, cdn_next, lim;
	__u32 zero = 0;
	__u16 port;
	int on_port, has_personal, has_cdn, cdn_client;

	cfg = bpf_map_lookup_elem(&rws_cfg, &zero);
	if (!cfg)
		return TC_ACT_UNSPEC;
	if (!parse(skb, (__u32)cfg->l2_len, 1, &key, &port))
		return TC_ACT_UNSPEC;
	personal = bpf_map_lookup_elem(&rws_personal, &key);
	on_port = bpf_map_lookup_elem(&rws_ports, &port) != NULL;
	cdn = bpf_map_lookup_elem(&rws_cdn_rules, &port);
	cdn_client = bpf_map_lookup_elem(&rws_cdn_clients, &key) != NULL;
	/* Без барьера clang сворачивает проверки указателей в ИЛИ, а верификатор
	 * такое запрещает: pointer |= pointer prohibited. */
	has_personal = personal != NULL;
	has_cdn = cdn != NULL;
	barrier_var(has_personal);
	barrier_var(on_port);
	barrier_var(has_cdn);
	barrier_var(cdn_client);
	if (!has_personal && !on_port && !has_cdn)
		return TC_ACT_UNSPEC;

	/* Тихий drop по CDN-правилу. В режиме reject порт с drop сюда не
	 * пишется — его SYN отбивает REJECT в netfilter. */
	if (cdn && cdn_client && cdn->action == CDN_DROP)
		return TC_ACT_SHOT;

	now = bpf_ktime_get_ns();
	st = client(&key, now);
	if (!st)
		return TC_ACT_UNSPEC;
	if (cdn && cdn_client) {
		__builtin_memcpy(ckey.addr, key.addr, sizeof(ckey.addr));
		ckey.port = port;
		cdn_st = cdn_client_state(&ckey, now);
	}

	rate = pick_rate(cfg, st, &key, now, skb->len, on_port ? cfg->down_rate : 0,
			 personal ? personal->down_rate : 0, on_port);
	cdn_rate = (cdn && cdn_client) ? cdn->down_rate : 0;
	if (!rate && !cdn_rate)
		return TC_ACT_UNSPEC;

	/* Своё время отправки мог назначить и TCP — берём более позднее */
	t = skb->tstamp;
	if (t < now)
		t = now;
	lim = now + cfg->horizon_ns;

	/* I3: состояние, отравленное старой версией или сбоем, лечится само */
	if (st->down_last > lim)
		st->down_last = now;
	if (cdn_st && cdn_st->down_last > lim)
		cdn_st->down_last = now;

	/* I4: обе корзины считаются в локальных переменных, пишутся обе или
	 * ни одной; пакет ждёт более позднее из двух времён */
	t_next = t;
	base_next = t;
	cdn_next = t;
	if (rate) {
		base_next = st->down_last + (__u64)skb->len * NSEC_PER_SEC / rate;
		if (base_next < t)
			base_next = t;
		if (base_next > t_next)
			t_next = base_next;
	}
	if (cdn_rate && cdn_st) {
		cdn_next = cdn_st->down_last + (__u64)skb->len * NSEC_PER_SEC / cdn_rate;
		if (cdn_next < t)
			cdn_next = t;
		if (cdn_next > t_next)
			t_next = cdn_next;
	}

	/* I1: сначала решение, потом запись — отброшенный пакет часы не двигает */
	if (t_next > t && t_next - now >= cfg->horizon_ns) {
		stat_inc(ST_DROPPED_DOWN);
		return TC_ACT_SHOT;
	}
	/* I2: записываемое значение не дальше горизонта */
	if (rate)
		st->down_last = base_next > lim ? lim : base_next;
	if (cdn_rate && cdn_st)
		cdn_st->down_last = cdn_next > lim ? lim : cdn_next;

	if (t_next <= t)
		return TC_ACT_UNSPEC;
	skb->tstamp = t_next;
	stat_inc(ST_DELAYED);
	return TC_ACT_UNSPEC;
}

SEC("tc")
int rws_ingress(struct __sk_buff *skb)
{
	struct personal_limit *personal;
	struct cdn_rule *cdn;
	struct cdn_state *cdn_st = NULL;
	struct cdn_state_key ckey = {};
	struct client_key key = {};
	struct client_state *st;
	struct shaper_cfg *cfg;
	__u64 now, rate, cdn_rate, base_t, cdn_t;
	__u32 zero = 0;
	__u16 port;
	int on_port, has_personal, has_cdn, cdn_client;

	cfg = bpf_map_lookup_elem(&rws_cfg, &zero);
	if (!cfg)
		return TC_ACT_UNSPEC;
	if (!parse(skb, (__u32)cfg->l2_len, 0, &key, &port))
		return TC_ACT_UNSPEC;
	personal = bpf_map_lookup_elem(&rws_personal, &key);
	on_port = bpf_map_lookup_elem(&rws_ports, &port) != NULL;
	cdn = bpf_map_lookup_elem(&rws_cdn_rules, &port);
	cdn_client = bpf_map_lookup_elem(&rws_cdn_clients, &key) != NULL;
	has_personal = personal != NULL;
	has_cdn = cdn != NULL;
	barrier_var(has_personal);
	barrier_var(on_port);
	barrier_var(has_cdn);
	barrier_var(cdn_client);
	if (!has_personal && !on_port && !has_cdn)
		return TC_ACT_UNSPEC;

	/* Тихий drop по CDN-правилу: SYN от nginx к Xray виден именно здесь */
	if (cdn && cdn_client && cdn->action == CDN_DROP)
		return TC_ACT_SHOT;

	now = bpf_ktime_get_ns();
	st = client(&key, now);
	if (!st)
		return TC_ACT_UNSPEC;
	if (cdn && cdn_client) {
		__builtin_memcpy(ckey.addr, key.addr, sizeof(ckey.addr));
		ckey.port = port;
		cdn_st = cdn_client_state(&ckey, now);
	}

	rate = pick_rate(cfg, st, &key, now, skb->len, on_port ? cfg->up_rate : 0,
			 personal ? personal->up_rate : 0, on_port);
	cdn_rate = (cdn && cdn_client) ? cdn->up_rate : 0;
	if (!rate && !cdn_rate)
		return TC_ACT_UNSPEC;

	/* I5: оба бюджета считаются до записи; burst проверяется по уже
	 * накопленной очереди, до добавления len (как в 1.9.0) */
	base_t = now;
	if (rate && st->up_next > now)
		base_t = st->up_next;
	cdn_t = now;
	if (cdn_rate && cdn_st && cdn_st->up_next > now)
		cdn_t = cdn_st->up_next;

	if (rate && base_t - now > cfg->burst_ns) {
		stat_inc(ST_DROPPED_UP);
		return TC_ACT_SHOT;
	}
	if (cdn_rate && cdn_st && cdn_t - now > cfg->burst_ns) {
		stat_inc(ST_DROPPED_UP);
		return TC_ACT_SHOT;
	}

	/* запись только после обеих проверок */
	if (rate)
		st->up_next = base_t + (__u64)skb->len * NSEC_PER_SEC / rate;
	if (cdn_rate && cdn_st)
		cdn_st->up_next = cdn_t + (__u64)skb->len * NSEC_PER_SEC / cdn_rate;
	return TC_ACT_UNSPEC;
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";
