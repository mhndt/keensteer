#define _GNU_SOURCE
#include "keensteer.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <linux/if_arp.h>
#include <linux/filter.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/wireless.h>
#include <netinet/in.h>
#include <poll.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#define OID_BNDSTRG_MSG 0x0950
#define BNDSTRG_MSG_LEN 112
#define BNDSTRG_MSG_LEN_3X 104 /* KeeneticOS 3.x drivers, same field offsets */
#define BNDSTRG_RSSI_OFF 71
#define BNDSTRG_MAC_OFF 88
#define BNDSTRG_UPDATE_ACTION 3
#define BNDSTRG_BAND_OFF 4
#define BNDSTRG_UPDATE_CONNECTED_OFF 95
#define BNDSTRG_UPDATE_MAC_OFF 88
#define BNDSTRG_BAND_5GHZ 1
#define BNDSTRG_BAND_2GHZ 2
#define LOAD_UPDATE_MS 3000
#define SINK_REPROBE_MS 30000
#define SINK_TIMEOUT_MS 500
#define RECONCILE_MS 60000
#define MAC_TABLE_ROW 140
#define RX_UNKNOWN UINT64_MAX
#define KDP_RESPONSE_INTERFACE 1
#define KDP_RESPONSE_NAME 2
#define STA_RSN_LEN 22
#define STA_AKM_FT_PSK 0x0200u
#define STA_AKM_FT_SAE 0x4000u

#ifdef KS_TEST
static uint8_t test_rrb[KS_MAX_PACKET], test_ioctl[KS_KDP_WRAPPER_LEN];
static size_t test_rrb_len, test_ioctl_len;
static unsigned int test_rrb_count, test_ioctl_count;
static uint16_t test_oid;
static int test_bss;
#endif

static uint8_t mac_table[UINT16_MAX];

static int nonblock(int fd)
{
	int f = fcntl(fd, F_GETFL, 0);
	return f < 0 || fcntl(fd, F_SETFL, f | O_NONBLOCK) < 0 ? -1 : 0;
}

static void sink_result(struct ks_state *s, struct ks_sink *sink, bool ready,
			uint64_t now)
{
	bool changed = sink->ready != ready;
	char ip[INET_ADDRSTRLEN];
	size_t i;

	if (sink->fd >= 0) close(sink->fd);
	sink->fd = -1;
	sink->ready = ready;
	sink->deadline_ms = 0;
	sink->next_probe_ms = now + SINK_REPROBE_MS;
	for (i = 0; i < s->cfg.n_ft_peers; i++)
		if (s->cfg.ft_peers[i].peer_ip.s_addr == sink->addr.s_addr)
			s->cfg.ft_peers[i].sink_ready = ready;
	if (changed || !sink->checked) {
		inet_ntop(AF_INET, &sink->addr, ip, sizeof(ip));
		ks_log(ready ? KS_LOG_INFO : KS_LOG_WARN,
		       "KDP source queries %s for %s: TCP/3517 %s",
		       ready ? "enabled" : "disabled", ip, ready ? "available" : "unavailable");
	}
	sink->checked = true;
}

static bool local_ipv4(struct in_addr addr)
{
	struct ifaddrs *all, *p;
	bool found = false;
	if (getifaddrs(&all)) return true;
	for (p = all; p; p = p->ifa_next)
		if (p->ifa_addr && p->ifa_addr->sa_family == AF_INET &&
		    ((struct sockaddr_in *) p->ifa_addr)->sin_addr.s_addr == addr.s_addr) {
			found = true; break;
		}
	freeifaddrs(all);
	return found;
}

static int open_ft(struct ks_state *s)
{
	/* only received KDP and RRB frames reach userspace */
	struct sock_filter prog[] = {
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, SKF_AD_OFF + SKF_AD_PKTTYPE),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, PACKET_OUTGOING, 4, 0),
		BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 12),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, KS_ETH_P_MTK_KDP, 1, 0),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, KS_ETH_P_RRB, 0, 1),
		BPF_STMT(BPF_RET | BPF_K, 0xffffffff),
		BPF_STMT(BPF_RET | BPF_K, 0),
	};
	struct sock_fprog fp = { sizeof(prog) / sizeof(prog[0]), prog };

	s->packet_fd = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, htons(ETH_P_ALL));
	if (s->packet_fd < 0 || nonblock(s->packet_fd)) return -1;
	if (setsockopt(s->packet_fd, SOL_SOCKET, SO_ATTACH_FILTER, &fp, sizeof(fp)))
		ks_log(KS_LOG_DEBUG, "packet filter unavailable: %s", strerror(errno));
	return 0;
}

static int open_usteer(struct ks_state *s)
{
	struct sockaddr_nl nl;
	struct sockaddr_in sin;
	int one = 1;

	s->netlink_fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
	s->udp_fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (s->netlink_fd < 0 || s->udp_fd < 0 || nonblock(s->netlink_fd) ||
	    nonblock(s->udp_fd)) return -1;
	memset(&nl, 0, sizeof(nl));
	nl.nl_family = AF_NETLINK;
	nl.nl_groups = RTMGRP_LINK;
	if (bind(s->netlink_fd, (struct sockaddr *) &nl, sizeof(nl))) return -1;
	setsockopt(s->udp_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	if (setsockopt(s->udp_fd, SOL_SOCKET, SO_BINDTODEVICE,
		       s->cfg.transport_if, strlen(s->cfg.transport_if) + 1)) return -1;
	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	sin.sin_port = htons(16720);
	return bind(s->udp_fd, (struct sockaddr *) &sin, sizeof(sin)) ? -1 : 0;
}

static void close_fd(int *fd)
{
	if (*fd >= 0) { close(*fd); *fd = -1; }
}

int ks_backend_open(struct ks_state *s)
{
	s->udp_fd = s->packet_fd = s->netlink_fd = -1;
	s->n_sinks = 0;
	s->ioctl_fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (s->ioctl_fd < 0) return -1;
	if (s->cfg.ft_enabled && open_ft(s)) {
		ks_log(KS_LOG_WARN, "FT disabled: %s", strerror(errno));
		close_fd(&s->packet_fd);
		s->cfg.ft_enabled = s->rrb_key_loaded = false;
		ks_secure_clear(s->rrb_key, sizeof(s->rrb_key));
	}
	if (s->cfg.usteer_enabled && open_usteer(s)) {
		ks_log(KS_LOG_WARN, "usteer disabled: %s", strerror(errno));
		close_fd(&s->netlink_fd); close_fd(&s->udp_fd);
		s->cfg.usteer_enabled = false;
	}
	if (!s->cfg.ft_enabled && !s->cfg.usteer_enabled) { ks_backend_close(s); return -1; }
	if (s->cfg.ft_enabled) for (size_t i = 0; i < s->cfg.n_ft_peers; i++) {
		struct ks_ft_peer *p = &s->cfg.ft_peers[i];
		size_t j;

		p->sink_ready = false;
		if (!p->used) continue;
		for (j = 0; j < s->n_sinks; j++)
			if (s->sinks[j].addr.s_addr == p->peer_ip.s_addr) break;
		if (j == s->n_sinks) {
			struct ks_sink *sink = &s->sinks[s->n_sinks++];

			memset(sink, 0, sizeof(*sink));
			sink->addr = p->peer_ip;
			sink->fd = -1;
		}
	}
	ks_backend_reprobe(s, ks_now_ms());
	return 0;
}

void ks_backend_update_load(struct ks_state *s)
{
	uint64_t now = ks_now_ms();
	bool rediscovered = false;
	size_t i;

	if (!s->cfg.usteer_enabled || now < s->next_load_ms) return;
	s->next_load_ms = now + LOAD_UPDATE_MS;
	for (i = 0; i < s->cfg.n_bss; i++) {
		struct ks_bss *b = &s->cfg.bss[i];
		uint8_t response[8] = {0};
		struct iwreq wrq;

		b->load = 0;
		if (!b->active || s->ioctl_fd < 0) continue;
		memset(&wrq, 0, sizeof(wrq));
		memcpy(wrq.ifr_name, b->ifname, strlen(b->ifname) + 1);
		wrq.u.data.pointer = response; wrq.u.data.length = sizeof(response);
		if (ioctl(s->ioctl_fd, KS_MTK_LOAD_IOCTL, &wrq) < 0 ||
		    wrq.u.data.length != sizeof(response) || response[1] > 4 || response[6] > 100)
			continue;
		if (response[2] != b->channel) {
			/* channel changes such as DFS moves raise no link event */
			if (rediscovered || ks_topology_discover(s)) continue;
			rediscovered = true; i = (size_t) -1; continue;
		}
		if (response[1] <= 3) {
			int op_class = ks_opclass(b->channel, 20 << response[1], response[3]);

			if (op_class && op_class != b->op_class) {
				ks_log(KS_LOG_INFO, "%s: operating class %d -> %d (%d MHz)",
				       b->ifname, b->op_class, op_class, 20 << response[1]);
				b->op_class = op_class;
			}
		}
		b->load = response[6];
	}
}

void ks_backend_abi_check(struct ks_state *s)
{
	size_t i, probed = 0, ok = 0;

	if (s->ioctl_fd < 0) return;
	for (i = 0; i < s->cfg.n_bss; i++) {
		struct ks_bss *b = &s->cfg.bss[i];
		uint8_t response[8] = {0};
		struct iwreq wrq;

		if (!b->active) continue;
		probed++;
		memset(&wrq, 0, sizeof(wrq));
		memcpy(wrq.ifr_name, b->ifname, strlen(b->ifname) + 1);
		wrq.u.data.pointer = response; wrq.u.data.length = sizeof(response);
		if (ioctl(s->ioctl_fd, KS_MTK_LOAD_IOCTL, &wrq) == 0 &&
		    wrq.u.data.length == sizeof(response) && response[1] <= 4 && response[6] <= 100)
			ok++;
	}
	if (probed && !ok)
		ks_log(KS_LOG_ERROR, "driver ABI check failed: load ioctl invalid on all %zu active BSS", probed);
}

void ks_backend_reprobe(struct ks_state *s, uint64_t now)
{
	size_t i;

	if (!s->cfg.ft_enabled) return;
	for (i = 0; i < s->n_sinks; i++) {
		struct ks_sink *sink = &s->sinks[i];
		struct sockaddr_in sin;

		if (sink->fd >= 0) {
			struct pollfd pfd = { sink->fd, POLLOUT, 0 };
			socklen_t len = sizeof(int);
			int error = 0, rc = poll(&pfd, 1, 0);

			if (rc < 0 && errno == EINTR) continue;
			if (rc < 0 || (pfd.revents & POLLNVAL)) {
				sink_result(s, sink, false, now);
			} else if (pfd.revents & (POLLOUT | POLLERR | POLLHUP)) {
				bool ready = !getsockopt(sink->fd, SOL_SOCKET, SO_ERROR, &error, &len) &&
					!error && !local_ipv4(sink->addr);

				sink_result(s, sink, ready, now);
			} else if (now >= sink->deadline_ms) {
				sink_result(s, sink, false, now);
			}
			continue;
		}
		if (now < sink->next_probe_ms) continue;
		if (local_ipv4(sink->addr)) {
			sink_result(s, sink, false, now);
			continue;
		}
		sink->fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
		if (sink->fd < 0 || nonblock(sink->fd)) {
			sink_result(s, sink, false, now);
			continue;
		}
		memset(&sin, 0, sizeof(sin));
		sin.sin_family = AF_INET;
		sin.sin_port = htons(3517);
		sin.sin_addr = sink->addr;
		if (!connect(sink->fd, (struct sockaddr *) &sin, sizeof(sin))) {
			sink_result(s, sink, true, now);
		} else if (errno == EINPROGRESS) {
			sink->deadline_ms = now + SINK_TIMEOUT_MS;
		} else {
			sink_result(s, sink, false, now);
		}
	}
}

static int priv_listed(int fd, const char *ifname, unsigned int cmd, const char *name)
{
	struct iw_priv_args args[256];
	struct iwreq wrq;
	unsigned int i;

	memset(&wrq, 0, sizeof(wrq));
	memcpy(wrq.ifr_name, ifname, strlen(ifname) + 1);
	wrq.u.data.pointer = args; wrq.u.data.length = sizeof(args) / sizeof(args[0]);
	if (ioctl(fd, SIOCGIWPRIV, &wrq) < 0 ||
	    wrq.u.data.length > sizeof(args) / sizeof(args[0])) return -1;
	for (i = 0; i < wrq.u.data.length; i++)
		if (args[i].cmd == cmd && !strncmp(args[i].name, name, IFNAMSIZ)) return 0;
	return -2;
}

static size_t token(const uint8_t *s, size_t len, size_t *pos, const uint8_t **tok)
{
	size_t start;

	while (*pos < len && (s[*pos] == ' ' || s[*pos] == '\t' || s[*pos] == '\r')) (*pos)++;
	start = *pos;
	while (*pos < len && s[*pos] > ' ') (*pos)++;
	*tok = s + start;
	return *pos - start;
}

static int mac_token(const uint8_t *t, size_t n, uint8_t mac[6])
{
	char buf[18];
	size_t i;

	if (n != 12) return -1;
	for (i = 0; i < 6; i++) {
		buf[i * 3] = (char) t[i * 2]; buf[i * 3 + 1] = (char) t[i * 2 + 1];
		buf[i * 3 + 2] = i < 5 ? ':' : 0;
	}
	return ks_mac_parse(buf, mac) ? 0 : -1;
}

static int number(const uint8_t *t, size_t n, int *v)
{
	int neg = n > 1 && *t == '-';

	if (neg) { t++; n--; }
	if (!n || n > 3) return -1;
	for (*v = 0; n; n--, t++) {
		if (*t < '0' || *t > '9') return -1;
		*v = *v * 10 + (*t - '0');
	}
	if (neg) *v = -*v;
	return 0;
}

static int counter(const uint8_t *t, size_t n, uint64_t *v)
{
	if (!n || n > 20) return -1;
	for (*v = 0; n; n--, t++) {
		if (*t < '0' || *t > '9') return -1;
		*v = *v * 10 + (uint64_t) (*t - '0');
	}
	return 0;
}

/*
 * get_mac_table text: a header naming the columns, then one row per
 * associated station starting with its MAC, the MediaTek BSS index in the
 * AP column and the averaged RSSI in dBm in the RSSI column. Returns -3
 * when no header is recognized.
 */
static int mac_table_parse(const uint8_t *buf, size_t len, uint8_t (*macs)[6],
			   int8_t *rssi, uint64_t *rxb, uint8_t *mlo, size_t cap, size_t *n, int *bss)
{
	size_t off = 0, cnt = 0;
	int col = -1, rcol = -1, xcol = -1, lcol = -1, idx = -1;

	while (off < len && buf[off]) {
		const uint8_t *line = buf + off, *t;
		size_t llen = 0, pos = 0, tlen, k;
		int ap = -1, r = 0, ml = 0;
		uint64_t rx = RX_UNKNOWN;
		uint8_t mac[6];

		while (off < len && buf[off] && buf[off] != '\n') { off++; llen++; }
		if (off < len && buf[off] == '\n') off++;
		tlen = token(line, llen, &pos, &t);
		if (!tlen) continue;
		if (col < 0) {
			if (tlen != 3 || memcmp(t, "MAC", 3)) return -3;
			for (k = 1; (tlen = token(line, llen, &pos, &t)) != 0; k++) {
				if (tlen == 2 && !memcmp(t, "AP", 2)) col = (int) k;
				if (tlen == 4 && !memcmp(t, "RSSI", 4)) rcol = (int) k;
				if (tlen == 3 && !memcmp(t, "RxB", 3)) xcol = (int) k;
				if (tlen == 2 && !memcmp(t, "ML", 2)) lcol = (int) k;
			}
			if (col < 0) return -3;
			continue;
		}
		if (mac_token(t, tlen, mac)) return -1;
		for (k = 1; (tlen = token(line, llen, &pos, &t)) != 0; k++) {
			if ((int) k == col && (number(t, tlen, &ap) || ap < 0)) return -1;
			if ((int) k == rcol && (number(t, tlen, &r) || r < -100 || r > -1)) r = 0;
			if ((int) k == xcol && counter(t, tlen, &rx)) rx = RX_UNKNOWN;
			if ((int) k == lcol && number(t, tlen, &ml)) ml = 0;
		}
		if (ap < 0) return -1;
		if (idx < 0) idx = ap; else if (idx != ap) return -1;
		for (k = 0; k < cnt; k++) if (ks_mac_equal(macs[k], mac)) return -1;
		if (cnt == cap) return -1;
		rssi[cnt] = (int8_t) r;
		rxb[cnt] = rx;
		mlo[cnt] = ml > 0;
		memcpy(macs[cnt++], mac, 6);
	}
	if (col < 0) return -3;
	*n = cnt; *bss = idx;
	return 0;
}

static int mac_table_query(struct ks_state *s, const struct ks_bss *b, uint8_t (*macs)[6],
			   int8_t *rssi, uint64_t *rxb, uint8_t *mlo, size_t cap, size_t *n, int *bss)
{
	struct iwreq wrq;

	memset(&wrq, 0, sizeof(wrq));
	memcpy(wrq.ifr_name, b->ifname, strlen(b->ifname) + 1);
	wrq.u.data.pointer = mac_table; wrq.u.data.length = sizeof(mac_table);
	/* the driver stops emitting rows once fewer than MAC_TABLE_ROW bytes remain */
	if (ioctl(s->ioctl_fd, KS_MTK_MAC_TABLE_IOCTL, &wrq) < 0 || !wrq.u.data.length ||
	    wrq.u.data.length > sizeof(mac_table) - MAC_TABLE_ROW) return -1;
	return mac_table_parse(mac_table, wrq.u.data.length, macs, rssi, rxb, mlo, cap, n, bss);
}

int ks_backend_reconcile(struct ks_state *s, uint64_t now)
{
	uint8_t macs[KS_MAX_STA][6], owner[KS_MAX_STA], mlo[KS_MAX_STA];
	int8_t rssi[KS_MAX_STA];
	uint64_t rxb[KS_MAX_STA];
	int index[KS_MAX_BSS];
	size_t i, j, n = 0, added = 0, moved = 0, dropped = 0;
	char mac[18];

	if (!s->cfg.usteer_enabled || s->reconcile_off || s->ioctl_fd < 0 ||
	    now < s->next_reconcile_ms) return -1;
	s->next_reconcile_ms = now + RECONCILE_MS;
	for (i = 0; i < s->cfg.n_bss; i++) {
		struct ks_bss *b = &s->cfg.bss[i];
		size_t cnt = 0, kept = 0;
		int rc;

		index[i] = -1;
		if (!b->active) continue;
		rc = priv_listed(s->ioctl_fd, b->ifname, KS_MTK_MAC_TABLE_IOCTL, "get_mac_table");
		if (!rc) rc = mac_table_query(s, b, macs + n, rssi + n, rxb + n, mlo + n, KS_MAX_STA - n, &cnt, &index[i]);
		if (rc < -1) {
			s->reconcile_off = true;
			ks_log(KS_LOG_WARN, "station reconciliation disabled: %s on %s",
			       rc == -2 ? "no get_mac_table" : "unknown get_mac_table format", b->ifname);
			return -1;
		}
		if (rc) {
			ks_log(KS_LOG_DEBUG, "station table query failed on %s", b->ifname);
			return -1;
		}
		for (j = 0; j < i; j++)
			if (index[j] >= 0 && index[j] == index[i]) return -1;
		for (j = 0; j < cnt; j++) {
			size_t k;
			for (k = 0; k < n; k++) if (ks_mac_equal(macs[k], macs[n + j])) break;
			if (k < n) {
				if (!mlo[k] || !mlo[n + j]) return -1;
				continue;
			}
			memmove(macs[n + kept], macs[n + j], 6);
			rssi[n + kept] = rssi[n + j];
			rxb[n + kept] = rxb[n + j];
			mlo[n + kept] = mlo[n + j];
			owner[n + kept++] = (uint8_t) i;
		}
		n += kept;
	}
	for (i = 0; i < KS_MAX_STA; i++) {
		struct ks_station *st = &s->stations[i];

		if (!st->used || !st->connected) continue;
		if (st->bss_index >= 0 && (size_t) st->bss_index < s->cfg.n_bss &&
		    !s->cfg.bss[st->bss_index].active) continue;
		for (j = 0; j < n && !ks_mac_equal(macs[j], st->addr); j++) ;
		if (j < n) continue;
		st->connected = false; st->connected_ms = now; dropped++;
		ks_mac_format(st->addr, mac);
		ks_log(KS_LOG_DEBUG, "reconcile: %s disconnected", mac);
	}
	for (j = 0; j < n; j++) {
		struct ks_station *st = ks_station_get(s, macs[j], true);
		int bss = owner[j];

		if (!st) continue;
		if (rssi[j]) { st->signal[bss] = rssi[j]; st->seen_ms[bss] = now; }
		if (rxb[j] == RX_UNKNOWN || !st->heard_ms[bss] || st->rx_bytes != rxb[j]) st->heard_ms[bss] = now;
		st->rx_bytes = rxb[j];
		if (st->connected && st->bss_index == bss) continue;
		if (st->connected) moved++; else added++;
		st->connected = true; st->bss_index = bss; st->connected_ms = now;
		st->seen_2ghz |= s->cfg.bss[bss].band == KS_BAND_2GHZ;
		st->seen_5ghz |= s->cfg.bss[bss].band == KS_BAND_5GHZ;
		ks_mac_format(st->addr, mac);
		ks_log(KS_LOG_DEBUG, "reconcile: %s connected on %s", mac, s->cfg.bss[bss].ifname);
	}
	if (added || moved || dropped)
		ks_log(KS_LOG_INFO, "station reconciliation: %zu connected, %zu moved, %zu disconnected",
		       added, moved, dropped);
	return 0;
}

void ks_backend_close(struct ks_state *s)
{
	int *fds[] = { &s->udp_fd, &s->packet_fd, &s->netlink_fd, &s->ioctl_fd };
	size_t i;
	for (i = 0; i < sizeof(fds) / sizeof(fds[0]); i++)
		if (*fds[i] >= 0) { close(*fds[i]); *fds[i] = -1; }
	for (i = 0; i < s->n_sinks; i++) close_fd(&s->sinks[i].fd);
	s->n_sinks = 0;
}

#ifdef KS_TEST
static bool test_query_fails[2];
static bool test_query_failing(const uint8_t *req);
#endif

static int priv_ioctl(struct ks_state *s, int bss, uint16_t oid, uint8_t *buf, size_t len)
{
	struct iwreq wrq;
	if (bss < 0 || (size_t) bss >= s->cfg.n_bss ||
	    !s->cfg.bss[bss].mtk_kdp || len > UINT16_MAX) return -1;
#ifdef KS_TEST
	if (s->ioctl_fd == -2 && len <= sizeof(test_ioctl)) {
		memcpy(test_ioctl, buf, len); test_ioctl_len = len;
		test_oid = oid; test_bss = bss; test_ioctl_count++;
		return oid == KS_OID_FT_QUERY && test_query_failing(buf) ? -1 : 0;
	}
#endif
	if (s->ioctl_fd < 0) return -1;
	memset(&wrq, 0, sizeof(wrq));
	memcpy(wrq.ifr_name, s->cfg.bss[bss].ifname,
	       strlen(s->cfg.bss[bss].ifname) + 1);
	wrq.u.data.pointer = buf; wrq.u.data.length = (uint16_t) len; wrq.u.data.flags = oid;
	return ioctl(s->ioctl_fd, KS_MTK_PRIV_IOCTL, &wrq) < 0 ? -1 : 0;
}

static void kdp_wrapper_add_key(uint8_t req[KS_KDP_WRAPPER_LEN],
				const struct ks_kdp_element *element);

int ks_backend_ft_query(struct ks_state *s, int bss_index,
			const struct ks_kdp_element *element, uint32_t correlation)
{
	uint8_t req[KS_KDP_WRAPPER_LEN]; int rc;
	size_t i;
	for (i = 0; i < s->cfg.n_ft_peers; i++)
		if (s->cfg.ft_peers[i].used && s->cfg.ft_peers[i].peer_ip.s_addr == correlation &&
		    s->cfg.ft_peers[i].sink_ready)
			break;
	if (i == s->cfg.n_ft_peers) {
		for (i = 0; i < s->n_sinks; i++)
			if (s->sinks[i].addr.s_addr == correlation && s->sinks[i].fd >= 0)
				return -3;
		return -2;
	}
	if (ks_kdp_build_wrapper(correlation, element, req)) return -1;
	rc = priv_ioctl(s, bss_index, KS_OID_FT_QUERY, req, sizeof(req));
	ks_secure_clear(req, sizeof(req)); return rc;
}

int ks_backend_ft_insert(struct ks_state *s, int bss_index, struct in_addr source,
			 const struct ks_kdp_element *element)
{
	uint8_t req[KS_KDP_WRAPPER_LEN]; int rc;
	const char *more;
	char mac[18];

	if (!source.s_addr || ks_kdp_build_wrapper(source.s_addr, element, req)) return -1;
	kdp_wrapper_add_key(req, element);
	rc = priv_ioctl(s, bss_index, KS_OID_FT_INSERT, req, sizeof(req));
	ks_secure_clear(req, sizeof(req));
	if (rc && bss_index >= 0 && (size_t) bss_index < s->cfg.n_bss &&
	    (more = ks_log_allow(&s->log_ft_insert, ks_now_ms()))) {
		ks_mac_format(ks_kdp_sta(element), mac);
		ks_log(KS_LOG_WARN, "FT key insert failed on %s for %s%s",
		       s->cfg.bss[bss_index].ifname, mac, more);
	}
	return rc;
}

/*
 * FT neighbor record: correlation IPv4, then the 802.11k neighbor fields
 * (BSSID, BSSID information, operating class, channel, PHY type), mobility
 * domain, present flag, state 2, changed flag and empty ACL lists. The
 * driver scans the channel when the BSS is missing from its scan table.
 */
int ks_backend_neighbor(struct ks_state *s, int peer_index, int channel, int op_class,
			bool present)
{
	uint8_t rec[29] = {0};
	struct ks_ft_peer *peer;
	size_t i;
	char mac[18];

	if (s->neighbor_off || peer_index < 0 || (size_t) peer_index >= s->cfg.n_ft_peers) return -1;
	peer = &s->cfg.ft_peers[peer_index];
	if (!peer->used || channel < 1 || channel > 177 || op_class < 1 || op_class > 255 ||
	    !ks_mac_unicast(peer->bssid)) return -1;
	for (i = 0; i < s->cfg.n_bss; i++)
		if (s->cfg.bss[i].active && s->cfg.bss[i].mtk_kdp) break;
	if (i == s->cfg.n_bss) return -1;
	memcpy(rec, &peer->peer_ip.s_addr, 4);
	memcpy(rec + 4, peer->bssid, 6);
	rec[0x0e] = (uint8_t) op_class;
	rec[0x0f] = (uint8_t) channel;
	rec[0x10] = channel <= 14 ? 7 : 9;
	rec[0x13] = present;
	rec[0x14] = 2;
	rec[0x15] = 1;
	errno = 0;
	if (priv_ioctl(s, (int) i, KS_OID_FT_NEIGHBOR, rec, sizeof(rec))) {
		if (errno == EOPNOTSUPP) {
			s->neighbor_off = true;
			ks_log(KS_LOG_WARN, "FT neighbor reports disabled: not supported on %s",
			       s->cfg.bss[i].ifname);
		} else
			ks_log(KS_LOG_DEBUG, "neighbor ioctl failed on %s", s->cfg.bss[i].ifname);
		return -1;
	}
	ks_mac_format(peer->bssid, mac);
	ks_log(KS_LOG_DEBUG, "neighbor %s %s channel %d on %s", mac,
	       present ? "added" : "removed", channel, s->cfg.bss[i].ifname);
	return 0;
}

int ks_backend_send_rrb(struct ks_state *s, const uint8_t dst[6],
			const uint8_t *frame, size_t len)
{
	struct sockaddr_ll ll;
	if (!frame || len < 20 || len > KS_MAX_PACKET || s->transport_ifindex <= 0 ||
	    !ks_mac_equal(frame, dst)) return -1;
#ifdef KS_TEST
	if (s->packet_fd == -2) {
		memcpy(test_rrb, frame, len); test_rrb_len = len; test_rrb_count++; return 0;
	}
#endif
	memset(&ll, 0, sizeof(ll)); ll.sll_family = AF_PACKET; ll.sll_ifindex = s->transport_ifindex;
	ll.sll_protocol = htons(KS_ETH_P_RRB); ll.sll_halen = 6; memcpy(ll.sll_addr, dst, 6);
	return sendto(s->packet_fd, frame, len, 0, (struct sockaddr *) &ll, sizeof(ll)) == (ssize_t) len ? 0 : -1;
}

static void kdp_sta_akm(struct ks_state *s, int bss, struct ks_kdp_element *e);

static int handle_packet(struct ks_state *s, const uint8_t *frame, size_t n,
			 int ifindex)
{
	struct ks_kdp_element e; uint32_t corr; uint8_t sta[6]; int bss;

	if (n < 14) return 0;
	if (frame[12] == 0xee && frame[13] == 0xee) {
		if (!ks_kdp_parse_signal50(frame, n, ifindex, &e, sta)) {
			bss = ks_bss_by_ifindex(s, ifindex);
			if (bss >= 0) {
				struct ks_station *st = ks_station_get(s, sta, true);
				if (st) { st->connected = true; st->bss_index = bss; st->connected_ms = ks_now_ms();
					st->seen_2ghz |= s->cfg.bss[bss].band == KS_BAND_2GHZ;
					st->seen_5ghz |= s->cfg.bss[bss].band == KS_BAND_5GHZ; }
				ks_kdp_prewarm_event(s, bss, &e);
			}
		} else if (n > 0x20 && frame[0x20] == 0xa0) {
			if (!ks_kdp_parse_signala0(frame, n, &e)) {
				bss = ks_bss_by_r1kh(s, ks_kdp_r1kh(&e));
				if (bss >= 0) {
					kdp_sta_akm(s, bss, &e);
					ks_rrb_send_pull(s, bss, &e);
				}
			}
		} else if (!ks_kdp_parse_signala1(frame, n, &corr, &e))
			ks_kdp_handle_response(s, ifindex, corr, &e);
		ks_secure_clear(&e, sizeof(e));
	} else if (frame[12] == 0x88 && frame[13] == 0xb7 &&
		   ifindex == s->transport_ifindex)
		ks_rrb_handle_frame(s, frame, n);
	return 1;
}

int ks_backend_handle_packet(struct ks_state *s)
{
	uint8_t frame[KS_MAX_PACKET];
	struct sockaddr_ll ll; socklen_t sl = sizeof(ll); ssize_t n;
	int rc;

	memset(&ll, 0, sizeof(ll));
	n = recvfrom(s->packet_fd, frame, sizeof(frame), MSG_DONTWAIT,
		     (struct sockaddr *) &ll, &sl);
	if (n < 0) return (errno == EAGAIN || errno == EWOULDBLOCK) ? 0 : -1;
	if (ll.sll_pkttype == PACKET_OUTGOING) return 1;
	rc = handle_packet(s, frame, (size_t) n, ll.sll_ifindex);
	ks_secure_clear(frame, (size_t) n);
	if (rc < 0) return rc;
	return 1;
}

static int bndstrg_parse(const uint8_t *p, size_t len, uint8_t mac[6], int *signal)
{
	int rssi = -127, i;
	if ((len != BNDSTRG_MSG_LEN && len != BNDSTRG_MSG_LEN_3X) || (p[0] != 0x01 && p[0] != 0x15) ||
	    !ks_mac_unicast(p + BNDSTRG_MAC_OFF)) return -1;
	for (i = 0; i < 3; i++) { int v = (int8_t) p[BNDSTRG_RSSI_OFF + i]; if (v >= -95 && v <= -30 && v > rssi) rssi = v; }
	if (rssi == -127) return -1;
	memcpy(mac, p + BNDSTRG_MAC_OFF, 6);
	*signal = rssi;
	return 0;
}

#ifdef KS_TEST
int ks_mtk_test_bndstrg(const uint8_t *buf, size_t len, uint8_t mac[6], int *signal)
{
	if (!buf || !mac || !signal) return -1;
	return bndstrg_parse(buf, len, mac, signal);
}
#endif

static void assoc_event(struct ks_state *s, int ifindex, const uint8_t mac[6], bool connected);

static int bndstrg_bss(const struct ks_state *s, uint8_t band)
{
	enum ks_band want;
	int found = -1;
	size_t i;

	if (band == BNDSTRG_BAND_5GHZ) want = KS_BAND_5GHZ;
	else if (band == BNDSTRG_BAND_2GHZ) want = KS_BAND_2GHZ;
	else return -1;

	for (i = 0; i < s->cfg.n_bss; i++) {
		if (!s->cfg.bss[i].active || s->cfg.bss[i].band != want) continue;
		if (found >= 0) return -1;
		found = (int) i;
	}
	return found;
}

static void assoc_bss_event(struct ks_state *s, int bss, const uint8_t mac[6], bool connected)
{
	struct ks_station *st;

	if (bss < 0 || !ks_mac_unicast(mac)) return;
	st = ks_station_get(s, mac, connected); if (!st) return;
	if (connected) {
		st->connected = true; st->bss_index = bss; st->connected_ms = ks_now_ms();
		st->seen_2ghz |= s->cfg.bss[bss].band == KS_BAND_2GHZ;
		st->seen_5ghz |= s->cfg.bss[bss].band == KS_BAND_5GHZ;
	} else if (st->connected && st->bss_index == bss) {
		st->connected = false; st->connected_ms = ks_now_ms();
	}
}

static void bndstrg_event(struct ks_state *s, int ifindex, const uint8_t *p, size_t len)
{
	struct ks_station *st;
	uint8_t mac[6];
	int rssi, bss;

	(void) ifindex;
	if ((len == BNDSTRG_MSG_LEN || len == BNDSTRG_MSG_LEN_3X) && p[0] == BNDSTRG_UPDATE_ACTION &&
	    p[BNDSTRG_UPDATE_CONNECTED_OFF] <= 1 &&
	    ks_mac_unicast(p + BNDSTRG_UPDATE_MAC_OFF)) {
		bss = bndstrg_bss(s, p[BNDSTRG_BAND_OFF]);
		if (bss >= 0)
			assoc_bss_event(s, bss, p + BNDSTRG_UPDATE_MAC_OFF,
					p[BNDSTRG_UPDATE_CONNECTED_OFF] != 0);
		return;
	}

	if (bndstrg_parse(p, len, mac, &rssi)) return;
	bss = bndstrg_bss(s, p[BNDSTRG_BAND_OFF]); if (bss < 0) return;
	st = ks_station_get(s, mac, true); if (!st) return;
	st->signal[bss] = rssi; st->seen_ms[bss] = st->heard_ms[bss] = ks_now_ms();
	st->seen_2ghz |= s->cfg.bss[bss].band == KS_BAND_2GHZ;
	st->seen_5ghz |= s->cfg.bss[bss].band == KS_BAND_5GHZ;
}

static void assoc_event(struct ks_state *s, int ifindex, const uint8_t mac[6], bool connected)
{
	assoc_bss_event(s, ks_bss_by_ifindex(s, ifindex), mac, connected);
}

static int wireless_events(struct ks_state *s, int ifindex, const uint8_t *w, size_t left)
{
	size_t off = 0;
	int handled = 0;
	while (left - off >= IW_EV_LCP_PK_LEN) {
		uint16_t elen, cmd;
		memcpy(&elen, w + off, 2); memcpy(&cmd, w + off + 2, 2);
		if (elen < IW_EV_LCP_PK_LEN || elen > left - off) return -1;
		if (cmd == IWEVCUSTOM && elen >= IW_EV_POINT_PK_LEN) {
			uint16_t dlen, flags;
			memcpy(&dlen, w + off + 4, 2); memcpy(&flags, w + off + 6, 2);
			if (flags == OID_BNDSTRG_MSG && dlen <= elen - IW_EV_POINT_PK_LEN) {
				bndstrg_event(s, ifindex, w + off + IW_EV_POINT_PK_LEN, dlen); handled++;
			}
		} else if ((cmd == IWEVREGISTERED || cmd == IWEVEXPIRED) &&
			   elen >= IW_EV_ADDR_PK_LEN) {
			uint16_t family;
			memcpy(&family, w + off + IW_EV_LCP_PK_LEN, 2);
			if (family == ARPHRD_ETHER) {
				assoc_event(s, ifindex, w + off + IW_EV_LCP_PK_LEN + 2,
					    cmd == IWEVREGISTERED); handled++;
			}
		}
		off += elen;
	}
	return off == left ? handled : -1;
}

#ifdef KS_TEST
int ks_mtk_test_wireless(struct ks_state *s, int ifindex, const uint8_t *buf, size_t len)
{
	if (!s || (!buf && len)) return -1;
	return wireless_events(s, ifindex, buf, len);
}

int ks_mtk_test_last_rrb(uint8_t *buf, size_t cap, size_t *len)
{
	if (!buf || !len || test_rrb_len > cap) return -1;
	memcpy(buf, test_rrb, test_rrb_len); *len = test_rrb_len; return 0;
}

int ks_mtk_test_last_ioctl(uint16_t *oid, int *bss, uint8_t *buf,
			   size_t cap, size_t *len)
{
	if (!oid || !bss || !buf || !len || test_ioctl_len > cap) return -1;
	*oid = test_oid; *bss = test_bss;
	memcpy(buf, test_ioctl, test_ioctl_len); *len = test_ioctl_len; return 0;
}

void ks_mtk_test_reset(void)
{
	ks_secure_clear(test_rrb, sizeof(test_rrb));
	ks_secure_clear(test_ioctl, sizeof(test_ioctl));
	test_rrb_len = test_ioctl_len = 0;
	test_rrb_count = test_ioctl_count = 0;
}

void ks_mtk_test_counts(unsigned int *rrb, unsigned int *ioctl)
{
	if (rrb) *rrb = test_rrb_count;
	if (ioctl) *ioctl = test_ioctl_count;
}

int ks_mtk_test_packet(struct ks_state *s, const uint8_t *buf, size_t len,
		       int ifindex)
{
	if (!s || !buf) return -1;
	return handle_packet(s, buf, len, ifindex);
}
#endif

int ks_backend_handle_netlink(struct ks_state *s)
{
	uint8_t buf[16384]; ssize_t n; struct nlmsghdr *nh;
	n = recv(s->netlink_fd, buf, sizeof(buf), MSG_DONTWAIT);
	if (n < 0) return (errno == EAGAIN || errno == EWOULDBLOCK) ? 0 : -1;
	for (nh = (struct nlmsghdr *) buf; NLMSG_OK(nh, n); nh = NLMSG_NEXT(nh, n)) {
		struct ifinfomsg *ifi; struct rtattr *rta; int rem, bss = -1;
		bool wireless = false;
		size_t i;
		if ((nh->nlmsg_type != RTM_NEWLINK && nh->nlmsg_type != RTM_DELLINK) ||
		    nh->nlmsg_len < NLMSG_LENGTH(sizeof(*ifi))) continue;
		ifi = NLMSG_DATA(nh); rem = IFLA_PAYLOAD(nh);
		for (i = 0; i < s->cfg.n_bss; i++)
			if (s->cfg.bss[i].ifindex == ifi->ifi_index) { bss = (int) i; break; }
		if (nh->nlmsg_type == RTM_DELLINK) {
			if (bss >= 0) {
				s->cfg.bss[bss].active = s->cfg.bss[bss].mtk_kdp = false;
				for (i = 0; i < KS_MAX_STA; i++)
					if (s->stations[i].used && s->stations[i].connected &&
					    s->stations[i].bss_index == bss) {
						s->stations[i].connected = false;
						s->stations[i].connected_ms = ks_now_ms();
					}
				for (i = 0; i < KS_MAX_KDP_PENDING; i++)
					if (s->kdp_pending[i].used && s->kdp_pending[i].source_bss == bss)
						ks_secure_clear(&s->kdp_pending[i], sizeof(s->kdp_pending[i]));
				for (i = 0; i < KS_MAX_KDP_CACHE; i++)
					if (s->kdp_cache[i].source_bss == bss)
						ks_secure_clear(&s->kdp_cache[i], sizeof(s->kdp_cache[i]));
				for (i = 0; i < KS_MAX_RRB_PENDING; i++)
					if (s->pull_pending[i].used && s->pull_pending[i].target_bss == bss)
						ks_secure_clear(&s->pull_pending[i], sizeof(s->pull_pending[i]));
			}
			continue;
		}
		for (rta = IFLA_RTA(ifi); RTA_OK(rta, rem); rta = RTA_NEXT(rta, rem)) if (rta->rta_type == IFLA_WIRELESS) {
			wireless = true;
			wireless_events(s, ifi->ifi_index, RTA_DATA(rta), RTA_PAYLOAD(rta));
		}
		if (!wireless && (bss >= 0 || ifi->ifi_index == s->transport_ifindex ||
				  ks_active_bss(s) < s->cfg.n_bss))
			(void) ks_topology_discover(s);
	}
	return 1;
}

#define KDP_STA       0x07
#define KDP_R0KH_ID   0x10
#define KDP_R0KH_LEN  0x40
#define KDP_PMKR0NAME 0x41
#define KDP_R1KH      0x51
#define KDP_S1KH      0x57
#define KDP_PMKR1NAME 0x61
#define KDP_PMK_R1    0x71
#define KDP_R0KH_MAC  0x91
#define KDP_PAIRWISE  0x97
#define KDP_AKM       0x9b
#define KDP_LIFETIME  0x9f
#define KDP_REASSOC   0xa3
#define KDP_KEY_LEN    0x0d
#define KDP_PMK_R1_EXT 0xa7
#define KDP_PMK_R1_LEN 32

#ifdef KS_TEST
static bool test_query_failing(const uint8_t *req)
{
	return test_query_fails[!memcmp(req + 12 + KDP_PMKR0NAME, (uint8_t[16]) {0}, 16)];
}

void ks_mtk_test_query_fail(bool named, bool any)
{
	test_query_fails[0] = named;
	test_query_fails[1] = any;
}
#endif

static const uint8_t ccmp[4] = { 0x00, 0x0f, 0xac, 0x04 };
static const uint8_t ft_sae[4] = { 0x00, 0x0f, 0xac, 0x09 };
static const uint8_t ft_psk[4] = { 0x00, 0x0f, 0xac, 0x04 };

static bool all_zero(const uint8_t *p, size_t len)
{
	uint8_t v = 0;
	while (len--) v |= *p++;
	return v == 0;
}

static int kdp_request_base(const uint8_t *buf, size_t len, bool require_r0)
{
	uint8_t r0n;
	if (!buf || len != KS_KDP_ELEMENT_LEN ||
	    memcmp(buf, "\xff\xff\x00\xa3\x00\x0e\x2e", 7) ||
	    !ks_mac_unicast(buf + KDP_STA)) return -1;
	r0n = buf[KDP_R0KH_LEN];
	if (r0n > KS_MAX_R0KH_ID || (require_r0 && !r0n) ||
	    (r0n && all_zero(buf + KDP_R0KH_ID, r0n))) return -1;
	return 0;
}

int ks_kdp_parse_element(const uint8_t *buf, size_t len, struct ks_kdp_element *out)
{
	if (!out || kdp_request_base(buf, len, true) ||
	    !ks_mac_unicast(buf + KDP_R1KH) || !ks_mac_unicast(buf + KDP_S1KH) ||
	    !ks_mac_equal(buf + KDP_STA, buf + KDP_S1KH) ||
	    !ks_mac_unicast(buf + KDP_R0KH_MAC))
		return -1;
	memcpy(out->raw, buf, len);
	return 0;
}

int ks_kdp_parse_signal50(const uint8_t *frame, size_t len, int ifindex,
			  struct ks_kdp_element *out, uint8_t sta[6])
{
	uint32_t plen;
	(void) ifindex;
	if (!frame || len < 59 || !out || !sta || frame[12] != 0xee || frame[13] != 0xee ||
	    frame[0x20] != 0x50) return -1;
	plen = ks_get_be32(frame + 0x2a);
	if ((plen != 9 && plen != 11) || 0x32u + plen > len || !ks_mac_unicast(frame + 0x34)) return -1;
	memset(out, 0, sizeof(*out));
	memcpy(out->raw, "\xff\xff\x00\xa3\x00\x0e\x2e", 7);
	memcpy(out->raw + KDP_STA, frame + 0x34, 6);
	memcpy(out->raw + KDP_S1KH, frame + 0x34, 6);
	memcpy(sta, frame + 0x34, 6);
	return 0;
}

static const uint8_t *kdp_signal(const uint8_t *frame, size_t len, uint8_t type,
				 uint32_t *elen)
{
	uint32_t plen;
	if (!frame || len < 0x32 || frame[12] != 0xee || frame[13] != 0xee ||
	    frame[0x20] != type) return NULL;
	plen = ks_get_be32(frame + 0x2a);
	if ((plen != KS_KDP_ELEMENT_LEN && plen != KS_KDP_ELEMENT_EXT_LEN) ||
	    len - 0x32 < plen) return NULL;
	*elen = plen;
	return frame + 0x32;
}

int ks_kdp_parse_signala1(const uint8_t *frame, size_t len, uint32_t *correlation,
			  struct ks_kdp_element *out)
{
	const uint8_t *p;
	uint32_t plen;

	if (!(p = kdp_signal(frame, len, 0xa1, &plen))) return -1;
	if (plen == KS_KDP_ELEMENT_EXT_LEN &&
	    (p[KDP_KEY_LEN] != KDP_PMK_R1_LEN ||
	     memcmp(p + KDP_PMK_R1, p + KDP_PMK_R1_EXT, KDP_PMK_R1_LEN)))
		return -1;
	if (correlation) memcpy(correlation, frame + 0x2e, 4);
	if (ks_kdp_parse_element(p, KS_KDP_ELEMENT_LEN, out)) return -1;
	out->raw[KDP_KEY_LEN] = 0;
	return 0;
}

int ks_kdp_parse_signala0(const uint8_t *frame, size_t len,
			  struct ks_kdp_element *out)
{
	uint32_t plen;

	if (!(frame = kdp_signal(frame, len, 0xa0, &plen))) return -1;
	if (plen == KS_KDP_ELEMENT_EXT_LEN &&
	    frame[KDP_KEY_LEN] && frame[KDP_KEY_LEN] != KDP_PMK_R1_LEN) return -1;
	if (!out ||
	    !ks_mac_unicast(frame + KDP_STA) ||
	    !ks_mac_unicast(frame + KDP_R1KH) ||
	    !ks_mac_equal(frame + KDP_STA, frame + KDP_S1KH) ||
	    all_zero(frame + KDP_PMKR0NAME, 16) ||
	    frame[KDP_R0KH_LEN] > KS_MAX_R0KH_ID ||
	    (frame[KDP_R0KH_LEN] &&
	     all_zero(frame + KDP_R0KH_ID, frame[KDP_R0KH_LEN])))
		return -1;
	memcpy(out->raw, frame, KS_KDP_ELEMENT_LEN);
	out->raw[KDP_KEY_LEN] = 0;
	return 0;
}

int ks_kdp_build_wrapper(uint32_t correlation, const struct ks_kdp_element *element,
			 uint8_t out[KS_KDP_WRAPPER_LEN])
{
	if (!correlation || !element || !out) return -1;
	memset(out, 0, KS_KDP_WRAPPER_LEN);
	memcpy(out, &correlation, 4);
	memcpy(out + 12, element->raw, KS_KDP_ELEMENT_LEN);
	out[12 + KDP_KEY_LEN] = 0;
	return 0;
}

static void kdp_wrapper_add_key(uint8_t req[KS_KDP_WRAPPER_LEN],
				const struct ks_kdp_element *element)
{
	req[12 + KDP_KEY_LEN] = KDP_PMK_R1_LEN;
	memcpy(req + 12 + KDP_PMK_R1_EXT, element->raw + KDP_PMK_R1, KDP_PMK_R1_LEN);
}

static void kdp_sta_akm(struct ks_state *s, int bss, struct ks_kdp_element *e)
{
	uint8_t rsn[STA_RSN_LEN] = {0};
	uint32_t akm = 0;
	char mac[18];

	memset(e->raw + KDP_AKM, 0, 4);
	memcpy(rsn, e->raw + KDP_STA, 6);
	if (!priv_ioctl(s, bss, KS_OID_STA_RSN, rsn, sizeof(rsn))) memcpy(&akm, rsn + 6, 4);
	akm &= STA_AKM_FT_PSK | STA_AKM_FT_SAE;
	if (akm == STA_AKM_FT_PSK) memcpy(e->raw + KDP_AKM, ft_psk, 4);
	else if (akm == STA_AKM_FT_SAE) memcpy(e->raw + KDP_AKM, ft_sae, 4);
	ks_mac_format(e->raw + KDP_STA, mac);
	ks_log(KS_LOG_DEBUG, "AKM of %s on %s: %s", mac, s->cfg.bss[bss].ifname,
	       akm == STA_AKM_FT_PSK ? "FT-PSK" : akm == STA_AKM_FT_SAE ? "FT-SAE" : "unknown");
}

static struct ks_kdp_pending *pending_new(struct ks_state *s)
{
	size_t i;
	for (i = 0; i < KS_MAX_KDP_PENDING; i++)
		if (!s->kdp_pending[i].used) {
			memset(&s->kdp_pending[i], 0, sizeof(s->kdp_pending[i]));
			s->kdp_pending[i].used = true;
			return &s->kdp_pending[i];
		}
	return NULL;
}

static bool pending_same(const struct ks_kdp_pending *p, int source_bss,
			 int peer_index, const uint8_t sta[6],
			 const uint8_t target_r1kh[6])
{
	return p->used && p->source_bss == source_bss &&
		p->peer_index == peer_index && ks_mac_equal(p->sta, sta) &&
		ks_mac_equal(p->target_r1kh, target_r1kh);
}

static void kdp_failure(struct ks_state *s, bool pull, int source_bss,
			const uint8_t sta[6], const char *reason)
{
	enum ks_log_level level = pull ? KS_LOG_WARN : KS_LOG_INFO;
	uint64_t now = ks_now_ms();
	const char *ifname = "unknown";
	char mac[18];

	if (level > ks_log_threshold || now < s->next_kdp_log_ms[pull]) return;
	s->next_kdp_log_ms[pull] = now + 1000;
	if (source_bss >= 0 && (size_t) source_bss < s->cfg.n_bss)
		ifname = s->cfg.bss[source_bss].ifname;
	ks_mac_format(sta, mac);
	ks_log(level, "KDP %s on %s for %s failed: %s",
	       pull ? "pull" : "prewarm", ifname, mac, reason);
}

static int kdp_query(struct ks_state *s, const struct ks_kdp_pending *p, bool named)
{
	struct ks_bss *bss = &s->cfg.bss[p->source_bss];
	struct ks_kdp_element q;
	int rc;

	memset(&q, 0, sizeof(q));
	memcpy(q.raw, "\xff\xff\x00\xa3\x00\x0e\x2e", 7);
	memcpy(q.raw + KDP_STA, p->sta, 6);
	memcpy(q.raw + KDP_R0KH_ID, bss->r0kh_id, bss->r0kh_id_len);
	q.raw[KDP_R0KH_LEN] = (uint8_t) bss->r0kh_id_len;
	if (named) memcpy(q.raw + KDP_PMKR0NAME, p->pmkr0name, 16);
	memcpy(q.raw + KDP_R1KH, p->target_r1kh, 6);
	memcpy(q.raw + KDP_S1KH, p->sta, 6);
	rc = ks_backend_ft_query(s, p->source_bss, &q, p->correlation);
	ks_secure_clear(&q, sizeof(q));
	return rc;
}

static void kdp_cache_store(struct ks_state *s, int source_bss,
			    const struct ks_kdp_element *e, uint64_t now)
{
	struct ks_kdp_cached *c, *to = NULL;
	uint64_t life = ks_kdp_lifetime(e);
	size_t i;

	if (life > KS_KDP_CACHE_S) life = KS_KDP_CACHE_S;
	for (i = 0; i < KS_MAX_KDP_CACHE; i++) {
		c = &s->kdp_cache[i];
		if (c->expires_ms > now && c->source_bss == source_bss &&
		    ks_mac_equal(c->element.raw + KDP_STA, e->raw + KDP_STA) &&
		    ks_mac_equal(c->element.raw + KDP_R1KH, e->raw + KDP_R1KH) &&
		    !memcmp(c->element.raw + KDP_PMKR0NAME, e->raw + KDP_PMKR0NAME, 16)) {
			to = c;
			break;
		}
		if (!to || c->expires_ms < to->expires_ms) to = c;
	}
	to->source_bss = source_bss;
	to->expires_ms = now + life * 1000;
	memcpy(&to->element, e, sizeof(to->element));
}

static void kdp_cache_drop(struct ks_state *s, const uint8_t sta[6])
{
	size_t i;

	for (i = 0; i < KS_MAX_KDP_CACHE; i++)
		if (ks_mac_equal(s->kdp_cache[i].element.raw + KDP_STA, sta))
			ks_secure_clear(&s->kdp_cache[i], sizeof(s->kdp_cache[i]));
}

static bool kdp_cache_find(const struct ks_state *s, const struct ks_kdp_pending *p,
			   uint64_t now, struct ks_kdp_element *out)
{
	const struct ks_bss *bss = &s->cfg.bss[p->source_bss];
	size_t i;

	for (i = 0; i < KS_MAX_KDP_CACHE; i++) {
		const struct ks_kdp_cached *c = &s->kdp_cache[i];
		const uint8_t *e = c->element.raw;

		if (c->expires_ms < now + 1000 || c->source_bss != p->source_bss ||
		    !ks_mac_equal(e + KDP_STA, p->sta) ||
		    !ks_mac_equal(e + KDP_R1KH, p->target_r1kh) ||
		    memcmp(e + KDP_PMKR0NAME, p->pmkr0name, 16) ||
		    !ks_mac_equal(e + KDP_R0KH_MAC, bss->bssid) ||
		    e[KDP_R0KH_LEN] != bss->r0kh_id_len ||
		    memcmp(e + KDP_R0KH_ID, bss->r0kh_id, bss->r0kh_id_len)) continue;
		memcpy(out, &c->element, sizeof(*out));
		ks_put_le32(out->raw + KDP_LIFETIME, (uint32_t) ((c->expires_ms - now) / 1000));
		return true;
	}
	return false;
}

static bool kdp_station_here(struct ks_state *s, const struct ks_kdp_pending *p)
{
	struct ks_station *st = ks_station_get(s, p->sta, false);

	return st && st->connected && st->bss_index >= 0 &&
		(size_t) st->bss_index < s->cfg.n_bss &&
		s->cfg.bss[st->bss_index].active &&
		!strcmp(s->cfg.bss[st->bss_index].ssid, s->cfg.bss[p->source_bss].ssid);
}

static int pending_miss(struct ks_state *s, struct ks_kdp_pending *p,
			const char *reason, bool refused)
{
	struct ks_kdp_element known;
	struct ks_kdp_pending q;
	char mac[18], why[96];
	bool found = false;
	int rc;

	if (!p->rrb_pull) {
		kdp_failure(s, false, p->source_bss, p->sta, reason);
		ks_secure_clear(p, sizeof(*p));
		return -1;
	}
	memcpy(&q, p, sizeof(q)); ks_secure_clear(p, sizeof(*p));
	if (q.source_bss >= 0 && (size_t) q.source_bss < s->cfg.n_bss &&
	    s->cfg.bss[q.source_bss].active && s->cfg.bss[q.source_bss].mtk_kdp) {
		bool have = kdp_cache_find(s, &q, ks_now_ms(), &known);
		bool here = kdp_station_here(s, &q);
		int other = -3;

		found = have && here;
		if (!found && (have || refused)) other = kdp_query(s, &q, false);
		if (have && !other) found = true;
		if (other == -1 && !here) kdp_cache_drop(s, q.sta);
		if (have && !found) ks_secure_clear(&known, sizeof(known));
		if (!found && !other) {
			snprintf(why, sizeof(why), "%s, driver only has another login", reason);
			reason = why;
		}
	}
	if (found) {
		ks_mac_format(q.sta, mac);
		ks_log(KS_LOG_INFO, "KDP pull on %s for %s answered from an earlier login",
		       s->cfg.bss[q.source_bss].ifname, mac);
	} else
		kdp_failure(s, true, q.source_bss, q.sta, reason);
	rc = ks_rrb_send_resp(s, q.peer_index, q.source_bss, q.nonce, q.sta,
			      found ? &known : NULL);
	if (found) ks_secure_clear(&known, sizeof(known));
	ks_secure_clear(&q, sizeof(q));
	return rc;
}

static int pending_submit(struct ks_state *s, struct ks_kdp_pending *p)
{
	struct ks_bss *bss;
	int rc;

	if (p->source_bss < 0 || (size_t) p->source_bss >= s->cfg.n_bss)
		return pending_miss(s, p, "source BSS unavailable", false);
	bss = &s->cfg.bss[p->source_bss];
	if (!bss->active || !bss->mtk_kdp || !bss->r0kh_id_len ||
	    bss->ifindex != p->source_ifindex)
		return pending_miss(s, p, "source BSS changed before query submission", false);
	rc = kdp_query(s, p, true);
	if (rc == -3) return 0;
	if (rc)
		return pending_miss(s, p,
			    rc == -2 ? "TCP/3517 unavailable" : "driver query submission failed",
			    rc != -2);
	p->submitted = true;
	return 0;
}

void ks_kdp_retry(struct ks_state *s, uint64_t now)
{
	size_t i;

	for (i = 0; i < KS_MAX_KDP_PENDING; i++) {
		struct ks_kdp_pending *p = &s->kdp_pending[i];

		if (p->used && !p->submitted && now < p->deadline_ms)
			(void) pending_submit(s, p);
	}
}

int ks_kdp_pull_request(struct ks_state *s, int source_bss, int peer_index,
			const uint8_t nonce[16], const uint8_t sta[6],
			const uint8_t pmkr0name[16])
{
	struct ks_kdp_pending *p;
	struct ks_bss *bss;
	struct ks_ft_peer *peer;
	size_t i;

	if (!s || !nonce || !sta || !pmkr0name || source_bss < 0 ||
	    (size_t) source_bss >= s->cfg.n_bss || peer_index < 0 ||
	    (size_t) peer_index >= s->cfg.n_ft_peers ||
	    all_zero(pmkr0name, 16)) return -1;
	bss = &s->cfg.bss[source_bss]; peer = &s->cfg.ft_peers[peer_index];
	if (!bss->active || !bss->mtk_kdp || !bss->r0kh_id_len || !peer->used)
		return -1;
	for (i = 0; i < KS_MAX_KDP_PENDING; i++) {
		p = &s->kdp_pending[i];
		if (!pending_same(p, source_bss, peer_index, sta, peer->r1kh_id)) continue;
		if (p->rrb_pull) {
			if (!memcmp(p->nonce, nonce, 16) &&
			    !memcmp(p->pmkr0name, pmkr0name, 16)) return 0;
			kdp_failure(s, true, source_bss, sta, "conflicting pending request");
			return ks_rrb_send_resp(s, peer_index, source_bss, nonce, sta, NULL);
		}
		ks_secure_clear(p, sizeof(*p));
	}
	p = pending_new(s);
	if (!p) {
		kdp_failure(s, true, source_bss, sta, "pending table full");
		return ks_rrb_send_resp(s, peer_index, source_bss, nonce, sta, NULL);
	}
	p->rrb_pull = true; p->correlation = peer->peer_ip.s_addr;
	memcpy(p->nonce, nonce, 16); memcpy(p->sta, sta, 6);
	memcpy(p->pmkr0name, pmkr0name, 16);
	memcpy(p->target_r1kh, peer->r1kh_id, 6);
	p->source_bss = source_bss; p->source_ifindex = bss->ifindex;
	p->peer_index = peer_index;
	p->deadline_ms = ks_now_ms() + s->cfg.kdp_timeout_ms;
	return pending_submit(s, p);
}

int ks_kdp_prewarm_event(struct ks_state *s, int source_bss,
			 const struct ks_kdp_element *event)
{
	size_t i, j;
	int accepted = 0;
	uint64_t now = ks_now_ms();

	if (!s->cfg.ft_enabled || !s->rrb_key_loaded || source_bss < 0 ||
	    (size_t) source_bss >= s->cfg.n_bss || !s->cfg.bss[source_bss].mtk_kdp ||
	    !event) return 0;
	for (i = 0; i < s->cfg.n_ft_peers; i++) {
		struct ks_ft_peer *peer = &s->cfg.ft_peers[i];
		struct ks_kdp_pending *p;
		bool blocked = false;

		if (!peer->used || !ks_mac_unicast(peer->r1kh_id) ||
		    ks_mac_equal(peer->bssid, s->cfg.bss[source_bss].bssid) ||
		    (peer->learned && peer->ssid[0] &&
		     strcmp(peer->ssid, s->cfg.bss[source_bss].ssid))) continue;
		for (j = 0; j < KS_MAX_KDP_PENDING; j++)
			if (pending_same(&s->kdp_pending[j], source_bss, (int) i,
					 event->raw + KDP_STA, peer->r1kh_id)) {
				if (s->kdp_pending[j].rrb_pull) { blocked = true; break; }
				ks_secure_clear(&s->kdp_pending[j], sizeof(s->kdp_pending[j]));
			}
		if (blocked) continue;
		p = pending_new(s);
		if (!p) break;
		if (!s->cfg.bss[source_bss].r0kh_id_len) {
			ks_secure_clear(p, sizeof(*p));
			break;
		}
		p->correlation = peer->peer_ip.s_addr;
		memcpy(p->sta, event->raw + KDP_STA, 6);
		memcpy(p->target_r1kh, peer->r1kh_id, 6);
		p->source_bss = source_bss;
		p->source_ifindex = s->cfg.bss[source_bss].ifindex;
		p->peer_index = (int) i;
		p->deadline_ms = now + s->cfg.kdp_timeout_ms;
		if (!pending_submit(s, p)) accepted++;
	}
	return accepted;
}

int ks_kdp_handle_response(struct ks_state *s, int ifindex, uint32_t correlation,
			   const struct ks_kdp_element *response)
{
	size_t i;
	uint64_t now = ks_now_ms();

	for (i = 0; i < KS_MAX_KDP_PENDING; i++) {
		struct ks_kdp_pending *p = &s->kdp_pending[i];
		const uint8_t *e = response->raw;
		struct ks_kdp_pending q;
		int peer, rc;

		if (!p->used || !p->submitted || p->correlation != correlation ||
		    now > p->deadline_ms || !ks_mac_equal(p->sta, e + KDP_STA) ||
		    !ks_mac_equal(p->sta, e + KDP_S1KH) ||
		    !ks_mac_equal(p->target_r1kh, e + KDP_R1KH)) continue;
		if (p->rrb_pull && memcmp(p->pmkr0name, e + KDP_PMKR0NAME, 16)) {
			p->response_errors |= KDP_RESPONSE_NAME;
			continue;
		}
		if (p->source_ifindex != ifindex) {
			p->response_errors |= KDP_RESPONSE_INTERFACE;
			continue;
		}
		peer = p->peer_index;
		if (p->source_bss < 0 || (size_t) p->source_bss >= s->cfg.n_bss)
			return pending_miss(s, p, "source BSS unavailable", false);
		if (e[KDP_R0KH_LEN] != s->cfg.bss[p->source_bss].r0kh_id_len ||
		    memcmp(e + KDP_R0KH_ID, s->cfg.bss[p->source_bss].r0kh_id,
			   e[KDP_R0KH_LEN]))
			return pending_miss(s, p, "driver returned another R0KH-ID", false);
		if (!ks_mac_equal(e + KDP_R0KH_MAC, s->cfg.bss[p->source_bss].bssid)) {
			char want[18], got[18], reason[80];

			ks_mac_format(s->cfg.bss[p->source_bss].bssid, want);
			ks_mac_format(e + KDP_R0KH_MAC, got);
			snprintf(reason, sizeof(reason), "driver selected BSS %s, expected %s", got, want);
			return pending_miss(s, p, reason, false);
		}
		if (!memcmp(e + KDP_PMKR0NAME, (uint8_t[16]) {0}, 16) ||
		    !memcmp(e + KDP_PMKR1NAME, (uint8_t[16]) {0}, 16) ||
		    !memcmp(e + KDP_PMK_R1, (uint8_t[32]) {0}, 32))
			return pending_miss(s, p, "driver returned empty key material", false);
		if (memcmp(e + KDP_PAIRWISE, ccmp, 4) ||
		    (memcmp(e + KDP_AKM, ft_sae, 4) && memcmp(e + KDP_AKM, ft_psk, 4)))
			return pending_miss(s, p, "unsupported driver cipher or AKM", false);
		if (!ks_get_le32(e + KDP_LIFETIME))
			return pending_miss(s, p, "driver returned zero key lifetime", false);
		memcpy(&q, p, sizeof(q)); ks_secure_clear(p, sizeof(*p));
		kdp_cache_store(s, q.source_bss, response, now);
		rc = q.rrb_pull ?
			ks_rrb_send_resp(s, peer, q.source_bss, q.nonce, q.sta, response) :
			ks_rrb_send_push(s, peer, response);
		ks_secure_clear(&q, sizeof(q));
		return rc;
	}
	return 0;
}

void ks_kdp_expire(struct ks_state *s, uint64_t now)
{
	size_t i;
	for (i = 0; i < KS_MAX_KDP_PENDING; i++)
		if (s->kdp_pending[i].used && now >= s->kdp_pending[i].deadline_ms) {
			struct ks_kdp_pending *p = &s->kdp_pending[i];
			const char *reason = "driver response timeout";

			if (!p->submitted)
				reason = "TCP/3517 readiness check did not complete before deadline";
			else if (p->response_errors & KDP_RESPONSE_INTERFACE)
				reason = "no matching response; driver answered on another interface";
			else if (p->response_errors & KDP_RESPONSE_NAME)
				reason = "no matching response; driver returned another PMKR0Name";
			(void) pending_miss(s, p, reason, false);
		}
}

const uint8_t *ks_kdp_sta(const struct ks_kdp_element *e) { return e->raw + KDP_STA; }
const uint8_t *ks_kdp_r0kh_id(const struct ks_kdp_element *e, size_t *len) { *len = e->raw[KDP_R0KH_LEN]; return e->raw + KDP_R0KH_ID; }
const uint8_t *ks_kdp_pmkr0name(const struct ks_kdp_element *e) { return e->raw + KDP_PMKR0NAME; }
const uint8_t *ks_kdp_r1kh(const struct ks_kdp_element *e) { return e->raw + KDP_R1KH; }
const uint8_t *ks_kdp_pmkr1name(const struct ks_kdp_element *e) { return e->raw + KDP_PMKR1NAME; }
const uint8_t *ks_kdp_pmkr1(const struct ks_kdp_element *e) { return e->raw + KDP_PMK_R1; }
const uint8_t *ks_kdp_r0kh_mac(const struct ks_kdp_element *e) { return e->raw + KDP_R0KH_MAC; }
const uint8_t *ks_kdp_akm(const struct ks_kdp_element *e) { return e->raw + KDP_AKM; }
uint32_t ks_kdp_lifetime(const struct ks_kdp_element *e) { return ks_get_le32(e->raw + KDP_LIFETIME); }

int ks_kdp_from_rrb(struct ks_kdp_element *e, const uint8_t sta[6],
		    const uint8_t *r0kh_id, size_t r0kh_len,
		    const uint8_t pmkr0name[16], const uint8_t target_r1kh[6],
		    const uint8_t pmkr1name[16], const uint8_t pmkr1[32],
		    const uint8_t r0kh_mac[6], uint16_t pairwise,
		    uint32_t expires, const uint8_t *akm)
{
	if (!e || !sta || !ks_mac_unicast(sta) || !r0kh_id || !r0kh_len ||
	    r0kh_len > KS_MAX_R0KH_ID || !target_r1kh || !ks_mac_unicast(target_r1kh) ||
	    !pmkr0name || !pmkr1name || !pmkr1 || !r0kh_mac ||
	    !ks_mac_unicast(r0kh_mac) || pairwise != 0x10 || !expires ||
	    !memcmp(pmkr0name, (uint8_t[16]) {0}, 16) ||
	    !memcmp(pmkr1name, (uint8_t[16]) {0}, 16) ||
	    !memcmp(pmkr1, (uint8_t[32]) {0}, 32)) return -1;
	memset(e, 0, sizeof(*e));
	memcpy(e->raw, "\xff\xff\x00\xa3\x00\x0e\x2e", 7);
	memcpy(e->raw + KDP_STA, sta, 6);
	memcpy(e->raw + KDP_R0KH_ID, r0kh_id, r0kh_len);
	e->raw[KDP_R0KH_LEN] = (uint8_t) r0kh_len;
	memcpy(e->raw + KDP_PMKR0NAME, pmkr0name, 16);
	memcpy(e->raw + KDP_R1KH, target_r1kh, 6);
	memcpy(e->raw + KDP_S1KH, sta, 6);
	memcpy(e->raw + KDP_PMKR1NAME, pmkr1name, 16);
	memcpy(e->raw + KDP_PMK_R1, pmkr1, 32);
	memcpy(e->raw + KDP_R0KH_MAC, r0kh_mac, 6);
	memcpy(e->raw + KDP_PAIRWISE, ccmp, 4);
	memcpy(e->raw + KDP_AKM, akm && !all_zero(akm, 4) ? akm : ft_sae, 4);
	ks_put_le32(e->raw + KDP_LIFETIME, expires);
	ks_put_le32(e->raw + KDP_REASSOC, 20);
	return 0;
}
