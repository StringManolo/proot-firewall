/* -*- c-set-style: "K&R"; c-basic-offset: 8 -*-
 *
 * This file is part of PRoot (firewall extension, added in the proot-firewall fork).
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License as
 * published by the Free Software Foundation; either version 2 of the
 * License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * General Public License for more details.
 */

/**
 * Firewall extension (--firewall=SOCKET).
 *
 * Before the tracee connects to, or sends a datagram to, an IPv4/IPv6
 * destination, one line describing the attempt is sent to the program
 * listening on the unix socket SOCKET, and the tracee stays stopped until
 * that program answers.  The answer decides: allow or deny (the syscall then
 * fails with ECONNREFUSED).
 *
 * This is deliberately synchronous: PRoot is a single-threaded tracer, so
 * while an answer is pending *every* tracee is paused.  If the program on the
 * other side is not reachable or answers anything but "A", the attempt is
 * denied (fail closed).
 *
 * Wire protocol, one line each way, '\n' terminated, fields separated by
 * '\t' (tab, newline, backslash and control characters inside a field are
 * written as \xHH):
 *
 *   proot -> program:  Q <seq> <op> <pid> <exe> <cmdline> <family> <ip> <port>
 *       seq      number of the request (1, 2, ...)
 *       op       connect | sendto | sendmsg | sendmmsg
 *       pid      pid of the tracee, as seen by the host
 *       exe      guest path of the executable ("?" if unknown)
 *       cmdline  /proc/<pid>/cmdline, NULs replaced by spaces ("" if unknown)
 *       family   4 or 6
 *       ip       numeric address (IPv4-mapped IPv6 addresses stay as ::ffff:a.b.c.d)
 *       port     destination port
 *
 *   proot -> program, once per connection, before any request:  H <version>
 *       the protocol version this PRoot speaks (2 = knows the R answer). A program that never receives it is talking to an
 *       older PRoot and must not send R: an old PRoot reads any answer that is not A as a deny.
 *
 *   program -> proot (one line, fields separated by '\t'):
 *       A <seq>                      allow
 *       D <seq>                      deny (the syscall fails with ECONNREFUSED)
 *       R <seq> <ip> <port>          allow, but connect to <ip>:<port> instead (a numeric address of the same family, or an IPv4
 *                                    one for an IPv6 socket: it is sent as ::ffff:a.b.c.d); used to send DNS to the app's
 *                                    resolver and traffic to its proxy.  Only connect() and sendto() can be redirected: for
 *                                    sendmsg()/sendmmsg() an R is an allow.
 *       a bare "A" or "D" (no <seq>) is accepted too; anything else = deny.
 *   <seq> is the number of the request being answered.  It lets answers arrive out of order, which is what an asynchronous
 *   decision maker needs; PRoot still waits for the answer of the request it sent.
 *
 * Only AF_INET and AF_INET6 destinations are reported; AF_UNIX and the like
 * are not network traffic.  sendto/sendmsg/sendmmsg without a destination
 * (connected sockets) are not reported: the connect(2) they depend on was.
 */

#include <errno.h>      /* E*, */
#include <string.h>     /* strncpy(3), memcpy(3), */
#include <stdio.h>      /* snprintf(3), */
#include <stdlib.h>     /* */
#include <stdint.h>     /* uint*_t, */
#include <unistd.h>     /* read(2), close(2), readlink(2), */
#include <fcntl.h>      /* open(2), O_*, */
#include <sys/types.h>  /* */
#include <sys/socket.h> /* socket(2), connect(2), send(2), AF_*, */
#include <sys/un.h>     /* struct sockaddr_un, */
#include <netinet/in.h> /* struct sockaddr_in*, */
#include <arpa/inet.h>  /* inet_ntop(3), ntohs(3), */

#include "extension/extension.h"
#include "tracee/tracee.h"
#include "tracee/reg.h"
#include "tracee/mem.h"
#include "tracee/abi.h"
#include "syscall/sysnum.h"
#include "syscall/syscall.h"
#include "cli/note.h"

#define FW_MAX_FIELD	1024
#define FW_MAX_VLEN	1024
#define FW_DENY_ERRNO	ECONNREFUSED
#define FW_HELLO	"H\t2\n"

/* PRoot is a single process: the connection to the decision maker is shared
 * by all the tracees.  */
static char fw_path[sizeof(((struct sockaddr_un *) 0)->sun_path)];
static int  fw_fd = -1;
static unsigned long fw_seq = 0;
static bool fw_warned = false;
static bool fw_dgram_warned = false;
static bool fw_send_warned = false;
static bool fw_cap_warned = false;

/* ----------------------------------------------------- tablas de redireccion */

/* IMPORTANTE: la clave (pid, sysnum) de fw_sends/fw_caps asume que
 * tracee->pid es el TID de Linux (cada hilo traceado tiene su propio
 * Tracee).  En PRoot esto es asi: cada Tracee se crea con el TID que
 * devuelve waitpid/clone.  Verificacion:
 *     grep -n "tracee->pid\s*=\|->pid =" src/tracee/tracee.c
 * Si por alguna razon fuera el TGID, dos hilos con sendto concurrente
 * podrian sobreescribirse la asociacion.  En un Android con musl el DNS
 * va por un solo hilo res_data_resolver, asi que no deberia afectar. */

static word_t fw_get_word(const Tracee *tracee, const uint8_t *data);

/* Resultado de la syscall con signo: en tracees de 32 bits peek_reg
 * devuelve el valor sin extender (-EAGAIN seria un numero enorme). */
static intptr_t fw_result(Tracee *tracee)
{
	intptr_t r = (intptr_t) peek_reg(tracee, CURRENT, SYSARG_RESULT);
	if (sizeof_word(tracee) == 4)
		r = (intptr_t) (int32_t) r;
	return r;
}

/* Conexiones (connect + getpeername). */
#define FW_MAX_CONN 32
struct fw_conn_entry {
	pid_t pid;
	int fd;
	int state;
	socklen_t orig_len;
	socklen_t redir_len;
	struct sockaddr_storage original;
	struct sockaddr_storage redirected;
	int pending;
	socklen_t p_orig_len;
	socklen_t p_redir_len;
	struct sockaddr_storage p_original;
	struct sockaddr_storage p_redirected;
	int a_pending;
};
static struct fw_conn_entry fw_conns[FW_MAX_CONN];

/* Datagramas (sendto DNS). */
#define FW_MAX_DGRAM 128
#define FW_DNS_HDR   12
#define FW_DNS_QMAX  256
#define FW_DNS_PKT   512

struct fw_dgram_entry {
	pid_t pid;
	int fd;
	int consumed;
	int pending;
	uint16_t dns_id;
	uint16_t question_len;
	uint8_t question[FW_DNS_QMAX];
	unsigned long gen;
	socklen_t orig_len;
	socklen_t redir_len;
	struct sockaddr_storage original;
	struct sockaddr_storage redirected;
};
static struct fw_dgram_entry fw_dgrams[FW_MAX_DGRAM];
static unsigned long fw_dgram_gen = 0;

/* Asociacion (pid) -> slot de fw_dgrams en vuelo, con gen. */
#define FW_MAX_SENDS 16
struct fw_send_entry {
	pid_t pid;
	int slot;
	unsigned long gen;
	int valid;
};
static struct fw_send_entry fw_sends[FW_MAX_SENDS];

/* Capacidad original del sockaddr, capturada en ENTER por (pid, sysnum). */
#define FW_MAX_CAPS 16
struct fw_cap_entry {
	pid_t pid;
	int sysnum;
	socklen_t capacity;
	unsigned long gen;
	int valid;
};
static struct fw_cap_entry fw_caps[FW_MAX_CAPS];
static unsigned long fw_cap_gen = 0;

/* ------------------------------------------------------------------ utils */

static void fw_remove_fd(pid_t pid, int fd)
{
	int i;

	for (i = 0; i < FW_MAX_CONN; i++)
		if (fw_conns[i].pid == pid && fw_conns[i].fd == fd &&
		    (fw_conns[i].state != 0 || fw_conns[i].pending || fw_conns[i].a_pending)) {
			fw_conns[i].state = 0;
			fw_conns[i].pending = 0;
			fw_conns[i].a_pending = 0;
		}
	for (i = 0; i < FW_MAX_DGRAM; i++)
		if (fw_dgrams[i].orig_len != 0 && fw_dgrams[i].pid == pid && fw_dgrams[i].fd == fd) {
			fw_dgrams[i].consumed = 1;
			fw_dgrams[i].pending = 0;
			fw_dgrams[i].orig_len = 0;
		}
	for (i = 0; i < FW_MAX_SENDS; i++)
		if (fw_sends[i].valid && fw_sends[i].pid == pid)
			fw_sends[i].valid = 0;
}

/* Abandona una entrada pending concreta validando generacion.  Seguro si
 * el slot ya fue reutilizado (gen no coincide). */
static void fw_dgram_abandon(int slot, unsigned long gen)
{
	struct fw_dgram_entry *e;

	if (slot < 0 || slot >= FW_MAX_DGRAM)
		return;
	e = &fw_dgrams[slot];
	if (e->gen != gen || !e->pending)
		return;
	e->consumed = 1;
	e->pending = 0;
	e->orig_len = 0;
}

static void fw_cap_invalidate(pid_t pid, int sysnum)
{
	int i;
	for (i = 0; i < FW_MAX_CAPS; i++)
		if (fw_caps[i].valid && fw_caps[i].pid == pid && fw_caps[i].sysnum == sysnum)
			fw_caps[i].valid = 0;
}

static void fw_cap_save(Tracee *tracee, int sysnum, socklen_t capacity)
{
	int i, slot = -1;

	for (i = 0; i < FW_MAX_CAPS; i++)
		if (!fw_caps[i].valid) { slot = i; break; }
	if (slot < 0) {
		unsigned long oldest = (unsigned long) -1;
		for (i = 0; i < FW_MAX_CAPS; i++)
			if (fw_caps[i].gen < oldest) { oldest = fw_caps[i].gen; slot = i; }
		if (!fw_cap_warned) {
			fw_cap_warned = true;
			note(tracee, WARNING, USER,
			     "firewall: tabla caps llena, evictando entradas");
		}
	}
	if (slot < 0) slot = 0;
	fw_caps[slot].pid = tracee->pid;
	fw_caps[slot].sysnum = sysnum;
	fw_caps[slot].capacity = capacity;
	fw_caps[slot].gen = ++fw_cap_gen;
	fw_caps[slot].valid = 1;
}

static socklen_t fw_cap_take(pid_t pid, int sysnum)
{
	int i;
	for (i = 0; i < FW_MAX_CAPS; i++)
		if (fw_caps[i].valid && fw_caps[i].pid == pid && fw_caps[i].sysnum == sysnum) {
			socklen_t c = fw_caps[i].capacity;
			fw_caps[i].valid = 0;
			return c;
		}
	return 0;
}

static void fw_cap_save_from_addrlen(Tracee *tracee, int sysnum, Reg reg)
{
	word_t p = peek_reg(tracee, CURRENT, reg);
	socklen_t capacity = 0;

	fw_cap_invalidate(tracee->pid, sysnum);
	if (p == 0) return;
	if (read_data(tracee, &capacity, p, sizeof(capacity)) < 0) return;
	fw_cap_save(tracee, sysnum, capacity);
}

static void fw_cap_save_from_msghdr(Tracee *tracee, int sysnum, Reg reg)
{
	const size_t w = sizeof_word(tracee);
	word_t msghdr = peek_reg(tracee, CURRENT, reg);
	uint32_t namelen = 0;

	fw_cap_invalidate(tracee->pid, sysnum);
	if (msghdr == 0) return;
	if (read_data(tracee, &namelen, msghdr + w, sizeof(namelen)) < 0) return;
	fw_cap_save(tracee, sysnum, (socklen_t) namelen);
}

/* Asocia (pid) al slot+gen de fw_dgrams.  Devuelve siempre 0 (si la tabla
 * esta llena expulsa la entrada mas antigua). */
static int fw_send_save(Tracee *tracee, pid_t pid, int slot, unsigned long gen)
{
	int i, s = -1;

	for (i = 0; i < FW_MAX_SENDS; i++) {
		if (fw_sends[i].valid && fw_sends[i].pid == pid) {
			/* Reutilizacion: abandonar dgram previo si sigue
			 * pending con su gen original (defensa). */
			fw_dgram_abandon(fw_sends[i].slot, fw_sends[i].gen);
			s = i;
			break;
		}
	}
	if (s < 0)
		for (i = 0; i < FW_MAX_SENDS; i++)
			if (!fw_sends[i].valid) { s = i; break; }
	if (s < 0) {
		/* Tabla llena: solo puede ser por tracees muertos entre
		 * ENTER y EXIT (un tracee vivo tiene como mucho un sendto en
		 * vuelo).  Expulsar la asociacion mas antigua y abandonar su
		 * dgram; si era de un tracee vivo, musl reintenta. */
		unsigned long oldest = (unsigned long) -1;
		for (i = 0; i < FW_MAX_SENDS; i++)
			if (fw_sends[i].gen < oldest) { oldest = fw_sends[i].gen; s = i; }
		if (s < 0) s = 0;
		if (!fw_send_warned) {
			fw_send_warned = true;
			note(tracee, WARNING, USER,
			     "firewall: tabla sends llena; expulsando la mas antigua");
		}
		fw_dgram_abandon(fw_sends[s].slot, fw_sends[s].gen);
	}
	fw_sends[s].pid = pid;
	fw_sends[s].slot = slot;
	fw_sends[s].gen = gen;
	fw_sends[s].valid = 1;
	return 0;
}

static int fw_send_take(pid_t pid)
{
	int i;
	for (i = 0; i < FW_MAX_SENDS; i++)
		if (fw_sends[i].valid && fw_sends[i].pid == pid) {
			int slot = fw_sends[i].slot;
			unsigned long gen = fw_sends[i].gen;
			fw_sends[i].valid = 0;
			if (slot < 0 || slot >= FW_MAX_DGRAM) return -1;
			if (fw_dgrams[slot].gen != gen) return -1;
			return slot;
		}
	return -1;
}

/* NUNCA evicta entradas pending: si no hay slot no-pending, devuelve -1. */
static int fw_dgram_alloc(Tracee *tracee)
{
	int i, oldest = -1;
	unsigned long oldest_gen = (unsigned long) -1;

	for (i = 0; i < FW_MAX_DGRAM; i++)
		if (fw_dgrams[i].consumed || fw_dgrams[i].orig_len == 0)
			return i;
	for (i = 0; i < FW_MAX_DGRAM; i++) {
		if (fw_dgrams[i].pending) continue;
		if (fw_dgrams[i].gen < oldest_gen) {
			oldest_gen = fw_dgrams[i].gen;
			oldest = i;
		}
	}
	if (oldest >= 0) {
		if (!fw_dgram_warned) {
			fw_dgram_warned = true;
			note(tracee, WARNING, USER,
			     "firewall: tabla dgram llena, evictando consultas completadas");
		}
		return oldest;
	}
	if (!fw_dgram_warned) {
		fw_dgram_warned = true;
		note(tracee, WARNING, USER,
		     "firewall: tabla dgram llena de pending; alguna consulta no se restaurara");
	}
	return -1;
}

static int fw_record_conn(pid_t pid, int fd,
			  const struct sockaddr *orig, socklen_t orig_len,
			  const struct sockaddr *redir, socklen_t redir_len)
{
	int i, slot = -1;

	for (i = 0; i < FW_MAX_CONN; i++)
		if ((fw_conns[i].state != 0 || fw_conns[i].pending || fw_conns[i].a_pending) &&
		    fw_conns[i].pid == pid && fw_conns[i].fd == fd) {
			slot = i; break;
		}
	if (slot < 0)
		for (i = 0; i < FW_MAX_CONN; i++)
			if (fw_conns[i].state == 0 && !fw_conns[i].pending && !fw_conns[i].a_pending) {
				slot = i; break;
			}
	if (slot < 0) return -1;

	fw_conns[slot].pid = pid;
	fw_conns[slot].fd = fd;
	fw_conns[slot].pending = 1;
	fw_conns[slot].p_orig_len = orig_len > sizeof(fw_conns[slot].p_original)
		? sizeof(fw_conns[slot].p_original) : orig_len;
	fw_conns[slot].p_redir_len = redir_len > sizeof(fw_conns[slot].p_redirected)
		? sizeof(fw_conns[slot].p_redirected) : redir_len;
	memcpy(&fw_conns[slot].p_original, orig, fw_conns[slot].p_orig_len);
	memcpy(&fw_conns[slot].p_redirected, redir, fw_conns[slot].p_redir_len);
	return 0;
}

static void fw_mark_connect_a(pid_t pid, int fd)
{
	int i;
	for (i = 0; i < FW_MAX_CONN; i++)
		if (fw_conns[i].pid == pid && fw_conns[i].fd == fd &&
		    (fw_conns[i].state != 0 || fw_conns[i].pending)) {
			fw_conns[i].a_pending = 1;
			return;
		}
}

static void fw_commit_conn(pid_t pid, int fd, int success)
{
	int i;
	for (i = 0; i < FW_MAX_CONN; i++) {
		if (fw_conns[i].pid != pid || fw_conns[i].fd != fd) continue;
		if (fw_conns[i].pending) {
			if (success) {
				fw_conns[i].state = 2;
				fw_conns[i].orig_len = fw_conns[i].p_orig_len;
				fw_conns[i].redir_len = fw_conns[i].p_redir_len;
				memcpy(&fw_conns[i].original, &fw_conns[i].p_original,
				       fw_conns[i].orig_len);
				memcpy(&fw_conns[i].redirected, &fw_conns[i].p_redirected,
				       fw_conns[i].redir_len);
			}
			fw_conns[i].pending = 0;
		}
		if (fw_conns[i].a_pending) {
			if (success)
				fw_conns[i].state = 0;
			fw_conns[i].a_pending = 0;
		}
		return;
	}
}

/* Devuelve slot (>=0) o -1 si no hay espacio.  El caller DEBE llamar a
 * fw_send_save(tracee, pid, slot, gen); si este falla, el dgram ya se
 * habra abandonado (no queda pending huerfano). */
static int fw_record_dgram(Tracee *tracee, int fd,
			   const struct sockaddr *orig, socklen_t orig_len,
			   const struct sockaddr *redir, socklen_t redir_len,
			   uint16_t dns_id, const uint8_t *question, uint16_t qlen)
{
	int slot = fw_dgram_alloc(tracee);
	if (slot < 0)
		return -1;

	fw_dgrams[slot].pid = tracee->pid;
	fw_dgrams[slot].fd = fd;
	fw_dgrams[slot].consumed = 0;
	fw_dgrams[slot].pending = 1;
	fw_dgrams[slot].dns_id = dns_id;
	fw_dgrams[slot].question_len = qlen;
	memcpy(fw_dgrams[slot].question, question, qlen);
	fw_dgrams[slot].gen = ++fw_dgram_gen;
	fw_dgrams[slot].orig_len = orig_len > sizeof(fw_dgrams[slot].original)
		? sizeof(fw_dgrams[slot].original) : orig_len;
	fw_dgrams[slot].redir_len = redir_len > sizeof(fw_dgrams[slot].redirected)
		? sizeof(fw_dgrams[slot].redirected) : redir_len;
	memcpy(&fw_dgrams[slot].original,  orig,  fw_dgrams[slot].orig_len);
	memcpy(&fw_dgrams[slot].redirected, redir, fw_dgrams[slot].redir_len);
	return slot;
}

static int fw_same_peer(const struct sockaddr *a, socklen_t alen,
			const struct sockaddr *b, socklen_t blen)
{
	if (alen < sizeof(sa_family_t) || blen < sizeof(sa_family_t)) return 0;
	if (a->sa_family != b->sa_family) return 0;
	if (a->sa_family == AF_INET) {
		const struct sockaddr_in *ia = (const struct sockaddr_in *) a;
		const struct sockaddr_in *ib = (const struct sockaddr_in *) b;
		if (alen < sizeof(*ia) || blen < sizeof(*ib)) return 0;
		return ia->sin_port == ib->sin_port &&
		       memcmp(&ia->sin_addr, &ib->sin_addr, 4) == 0;
	}
	if (a->sa_family == AF_INET6) {
		const struct sockaddr_in6 *ia = (const struct sockaddr_in6 *) a;
		const struct sockaddr_in6 *ib = (const struct sockaddr_in6 *) b;
		if (alen < sizeof(*ia) || blen < sizeof(*ib)) return 0;
		return ia->sin6_port == ib->sin6_port &&
		       ia->sin6_scope_id == ib->sin6_scope_id &&
		       memcmp(&ia->sin6_addr, &ib->sin6_addr, 16) == 0;
	}
	return 0;
}

static socklen_t fw_read_sockaddr(Tracee *tracee, word_t addr, socklen_t capacity,
				  struct sockaddr_storage *out)
{
	sa_family_t fam;
	socklen_t to_read;

	if (addr == 0 || capacity < (socklen_t) sizeof(sa_family_t)) return 0;
	if (read_data(tracee, &fam, addr, sizeof(fam)) < 0) return 0;
	if (fam == AF_INET)
		to_read = (socklen_t) sizeof(struct sockaddr_in);
	else if (fam == AF_INET6)
		to_read = (socklen_t) sizeof(struct sockaddr_in6);
	else
		return 0;
	if (capacity < to_read) return 0;
	if (read_data(tracee, out, addr, to_read) < 0) return 0;
	return to_read;
}

static size_t fw_read_first_iovec(Tracee *tracee, word_t msghdr, uint8_t *buf, size_t max)
{
	const size_t w = sizeof_word(tracee);
	uint8_t hdr[3 * 8];
	word_t iov_ptr;
	uint8_t iov[2 * 8];
	word_t iov_base;
	size_t iov_len, n;

	if (read_data(tracee, hdr, msghdr, 3 * w) < 0) return 0;
	iov_ptr = fw_get_word(tracee, hdr + 2 * w);
	if (iov_ptr == 0) return 0;
	if (read_data(tracee, iov, iov_ptr, 2 * w) < 0) return 0;
	iov_base = fw_get_word(tracee, iov);
	iov_len  = (size_t) fw_get_word(tracee, iov + w);
	if (iov_base == 0 || iov_len == 0) return 0;
	n = iov_len < max ? iov_len : max;
	if (read_data(tracee, buf, iov_base, n) < 0) return 0;
	return n;
}

static int fw_normalize_question(uint8_t *question, uint16_t qlen)
{
	size_t pos = 0;
	while (pos < qlen) {
		uint8_t label = question[pos++];
		size_t i;
		if (label == 0) return 0;
		if (label > 63 || pos + label > qlen) return -1;
		for (i = 0; i < label; i++) {
			uint8_t c = question[pos + i];
			if (c >= 'A' && c <= 'Z') question[pos + i] = (uint8_t) (c + 32);
		}
		pos += label;
	}
	return -1;
}

static int fw_parse_dns(const uint8_t *buf, size_t len, int expect_qr,
			uint16_t *dns_id, uint8_t *question, uint16_t *question_len)
{
	size_t pos = FW_DNS_HDR;
	uint16_t qd;
	uint8_t label, opcode;
	size_t qlen;

	if (len < FW_DNS_HDR) return -1;
	if (((buf[2] >> 7) & 1) != (uint8_t) expect_qr) return -1;
	opcode = (uint8_t) ((buf[2] >> 3) & 0x0f);
	if (opcode != 0) return -1;
	qd = (uint16_t) (((uint16_t) buf[4] << 8) | buf[5]);
	if (qd != 1) return -1;
	for (;;) {
		if (pos >= len) return -1;
		label = buf[pos++];
		if (label == 0) break;
		if (label > 63) return -1;
		pos += label;
		if (pos > len) return -1;
	}
	if (pos + 4 > len) return -1;
	pos += 4;
	qlen = pos - FW_DNS_HDR;
	if (qlen == 0 || qlen > FW_DNS_QMAX) return -1;

	*dns_id = (uint16_t) (((uint16_t) buf[0] << 8) | buf[1]);
	memcpy(question, buf + FW_DNS_HDR, qlen);
	*question_len = (uint16_t) qlen;
	return 0;
}

static void fw_restore_conn(Tracee *tracee, int fd, word_t addr, socklen_t capacity,
			    word_t addrlen_ptr)
{
	struct fw_conn_entry *e = NULL;
	struct sockaddr_storage current;
	socklen_t current_len, len;
	int i;

	if (addr == 0 || capacity == 0) return;
	if (fw_result(tracee) < 0) return;
	for (i = 0; i < FW_MAX_CONN; i++)
		if (fw_conns[i].state == 2 && fw_conns[i].pid == tracee->pid && fw_conns[i].fd == fd) {
			e = &fw_conns[i]; break;
		}
	if (e == NULL) return;
	memset(&current, 0, sizeof(current));
	current_len = fw_read_sockaddr(tracee, addr, capacity, &current);
	if (current_len == 0) return;
	if (!fw_same_peer((const struct sockaddr *) &current, current_len,
			  (const struct sockaddr *) &e->redirected, e->redir_len))
		return;
	if (capacity < e->orig_len) return;
	if (write_data(tracee, addr, &e->original, e->orig_len) < 0) return;
	if (addrlen_ptr != 0) {
		len = e->orig_len;
		if (write_data(tracee, addrlen_ptr, &len, sizeof(len)) < 0)
			note(tracee, WARNING, USER,
			     "firewall: getpeername addrlen no escrito (addr OK)");
	}
}

static void fw_restore_dgram(Tracee *tracee, int fd, word_t addr, socklen_t capacity,
			     word_t addrlen_ptr,
			     const uint8_t *payload, size_t payload_len)
{
	struct fw_dgram_entry *best = NULL;
	struct sockaddr_storage current;
	socklen_t current_len, len;
	uint16_t dns_id, qlen;
	uint8_t question[FW_DNS_QMAX];
	int i;

	if (addr == 0 || capacity == 0 || payload == NULL || payload_len == 0) return;
	if (fw_result(tracee) < 0) return;
	if (fw_parse_dns(payload, payload_len, 1, &dns_id, question, &qlen) < 0) return;
	if (fw_normalize_question(question, qlen) < 0) return;
	memset(&current, 0, sizeof(current));
	current_len = fw_read_sockaddr(tracee, addr, capacity, &current);
	if (current_len == 0) return;

	for (i = 0; i < FW_MAX_DGRAM; i++) {
		struct fw_dgram_entry *e = &fw_dgrams[i];
		if (e->consumed || e->pending || e->orig_len == 0) continue;
		if (e->pid != tracee->pid || e->fd != fd) continue;
		if (e->dns_id != dns_id || e->question_len != qlen) continue;
		if (memcmp(e->question, question, qlen) != 0) continue;
		if (!fw_same_peer((const struct sockaddr *) &current, current_len,
				  (const struct sockaddr *) &e->redirected, e->redir_len))
			continue;
		best = e;
		break;
	}
	if (best == NULL) return;
	if (capacity < best->orig_len) return;
	if (write_data(tracee, addr, &best->original, best->orig_len) < 0) return;
	best->consumed = 1;
	if (addrlen_ptr != 0) {
		len = best->orig_len;
		if (write_data(tracee, addrlen_ptr, &len, sizeof(len)) < 0)
			note(tracee, WARNING, USER,
			     "firewall: recvfrom addrlen no escrito (addr OK)");
	}
}

static const FilteredSysnum filtered_sysnums[] = {
	{ PR_connect,     FILTER_SYSEXIT },
	{ PR_sendto,      FILTER_SYSEXIT },
	{ PR_sendmsg,     0 },
	{ PR_sendmmsg,    0 },
	{ PR_recvfrom,    FILTER_SYSEXIT },
	{ PR_recvmsg,     FILTER_SYSEXIT },
	{ PR_getpeername, FILTER_SYSEXIT },
	{ PR_close,       0 },
	FILTERED_SYSNUM_END,
};

/* ------------------------------------------------------------------ I/O */

static int fw_send_all(int fd, const char *buf, size_t len);

static int fw_open(void)
{
	struct sockaddr_un sa;
	int fd;

	fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0)
		return -1;
	/* The tracees are forked from PRoot: they must not inherit it.  */
	(void) fcntl(fd, F_SETFD, FD_CLOEXEC);

	memset(&sa, 0, sizeof(sa));
	sa.sun_family = AF_UNIX;
	strncpy(sa.sun_path, fw_path, sizeof(sa.sun_path) - 1);

	if (connect(fd, (struct sockaddr *) &sa, sizeof(sa)) < 0) {
		close(fd);
		return -1;
	}

	/* Say which protocol we speak (see the top of the file).  */
	if (fw_send_all(fd, FW_HELLO, sizeof(FW_HELLO) - 1) < 0) {
		close(fd);
		return -1;
	}
	return fd;
}

static void fw_close(void)
{
	if (fw_fd >= 0)
		close(fw_fd);
	fw_fd = -1;
}

static int fw_send_all(int fd, const char *buf, size_t len)
{
	while (len > 0) {
		/* MSG_NOSIGNAL: a dead peer must give EPIPE, not kill PRoot.  */
		ssize_t n = send(fd, buf, len, MSG_NOSIGNAL);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		buf += n;
		len -= (size_t) n;
	}
	return 0;
}

typedef struct {
	int verdict;		/* 'A', 'D' or 'R' */
	char ip[INET6_ADDRSTRLEN];
	unsigned int port;
} Answer;

/* Parse one answer line for request @seq.  A wrong sequence number is a protocol error: deny.  */
static Answer fw_parse_answer(const char *line, unsigned long seq)
{
	Answer a;
	char buf[128];
	char *f[5];
	int n = 0;
	char *p;

	memset(&a, 0, sizeof(a));
	a.verdict = 'D';

	strncpy(buf, line, sizeof(buf) - 1);
	buf[sizeof(buf) - 1] = '\0';
	for (p = buf; n < 5; ) {
		f[n++] = p;
		p = strchr(p, '\t');
		if (p == NULL)
			break;
		*p++ = '\0';
	}

	if (n >= 2 && strtoul(f[1], NULL, 10) != seq)
		return a;
	if (f[0][0] == 'A' && f[0][1] == '\0')
		a.verdict = 'A';
	else if (f[0][0] == 'R' && f[0][1] == '\0' && n == 4) {
		char *end;
		unsigned long port = strtoul(f[3], &end, 10);
		if (*end == '\0' && port > 0 && port < 65536 && strlen(f[2]) < sizeof(a.ip)) {
			strcpy(a.ip, f[2]);
			a.port = (unsigned int) port;
			a.verdict = 'R';
		}
	}
	return a;
}

/* Wait (as long as it takes) for the answer line.  Returns 0 and the line, or -1 on error / end of file.  */
static int fw_read_line(int fd, char *line, size_t max)
{
	size_t n = 0;

	for (;;) {
		char c;
		ssize_t r = read(fd, &c, 1);
		if (r < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (r == 0)
			return -1;
		if (c == '\n')
			break;
		if (n + 1 < max)
			line[n++] = c;
	}
	line[n] = '\0';
	return 0;
}

/* Ask the decision maker.  One reconnection is attempted because the connection can be stale (the app was restarted).
 * Anything that goes wrong is a deny.  */
static Answer fw_ask(Tracee *tracee, const char *request, size_t len, unsigned long seq)
{
	Answer denied;
	int attempt;

	memset(&denied, 0, sizeof(denied));
	denied.verdict = 'D';

	for (attempt = 0; attempt < 2; attempt++) {
		char line[128];

		if (fw_fd < 0) {
			fw_fd = fw_open();
			if (fw_fd < 0)
				continue;
		}

		if (fw_send_all(fw_fd, request, len) == 0 && fw_read_line(fw_fd, line, sizeof(line)) == 0)
			return fw_parse_answer(line, seq);
		fw_close();
	}

	if (!fw_warned) {
		fw_warned = true;
		note(tracee, WARNING, USER,
			"firewall: can't reach %s, denying network access", fw_path);
	}
	return denied;
}

/* --------------------------------------------------------------- request */

/* Append @in to @out (size @max) escaping what would break the format.  */
static size_t fw_escape(char *out, size_t max, size_t pos, const char *in, size_t in_len)
{
	static const char hex[] = "0123456789abcdef";
	size_t i;

	for (i = 0; i < in_len; i++) {
		unsigned char c = (unsigned char) in[i];
		if (c < 0x20 || c == '\\' || c == 0x7f) {
			if (pos + 4 >= max)
				break;
			out[pos++] = '\\';
			out[pos++] = 'x';
			out[pos++] = hex[c >> 4];
			out[pos++] = hex[c & 15];
		}
		else {
			if (pos + 1 >= max)
				break;
			out[pos++] = (char) c;
		}
	}
	return pos;
}

static size_t fw_read_cmdline(pid_t pid, char *buf, size_t max)
{
	char path[64];
	ssize_t n;
	size_t i;
	int fd;

	snprintf(path, sizeof(path), "/proc/%d/cmdline", (int) pid);
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return 0;
	n = read(fd, buf, max);
	close(fd);
	if (n <= 0)
		return 0;

	/* NUL-separated arguments -> spaces (and drop the final NUL).  */
	while (n > 0 && buf[n - 1] == '\0')
		n--;
	for (i = 0; i < (size_t) n; i++)
		if (buf[i] == '\0')
			buf[i] = ' ';
	return (size_t) n;
}

/* Make the tracee's syscall use another destination: a sockaddr of the same family as the original one pointing to
 * @ip:@port, stored in the tracee's memory and put in the address argument @addr_reg (length in @len_reg).  Returns 0, or
 * -FW_DENY_ERRNO when this cannot be done (fail closed).  */
static int fw_redirect(Tracee *tracee, int family, const Answer *a,
		       Reg addr_reg, Reg len_reg,
		       struct sockaddr_storage *out, socklen_t *out_len)
{
	struct sockaddr_in in4;
	struct sockaddr_in6 in6;
	const void *data;
	size_t size;
	unsigned char v4[4];
	int status;

	if (inet_pton(AF_INET, a->ip, v4) == 1) {
		if (family == 4) {
			memset(&in4, 0, sizeof(in4));
			in4.sin_family = AF_INET;
			in4.sin_port = htons((uint16_t) a->port);
			memcpy(&in4.sin_addr, v4, 4);
			data = &in4;
			size = sizeof(in4);
		}
		else {
			/* an IPv6 socket reaches an IPv4 address as ::ffff:a.b.c.d */
			memset(&in6, 0, sizeof(in6));
			in6.sin6_family = AF_INET6;
			in6.sin6_port = htons((uint16_t) a->port);
			in6.sin6_addr.s6_addr[10] = 0xff;
			in6.sin6_addr.s6_addr[11] = 0xff;
			memcpy(&in6.sin6_addr.s6_addr[12], v4, 4);
			data = &in6;
			size = sizeof(in6);
		}
	}
	else if (family == 6 && inet_pton(AF_INET6, a->ip, &in6.sin6_addr) == 1) {
		struct in6_addr addr = in6.sin6_addr;
		memset(&in6, 0, sizeof(in6));
		in6.sin6_family = AF_INET6;
		in6.sin6_port = htons((uint16_t) a->port);
		in6.sin6_addr = addr;
		data = &in6;
		size = sizeof(in6);
	}
	else
		return -FW_DENY_ERRNO;

	if (out != NULL && out_len != NULL) {
		memset(out, 0, sizeof(*out));
		memcpy(out, data, size);
		*out_len = (socklen_t) size;
	}
	status = set_sysarg_data(tracee, data, size, addr_reg);
	if (status < 0)
		return -FW_DENY_ERRNO;
	poke_reg(tracee, len_reg, size);
	return 0;
}

/* Build the request for one destination and wait for the verdict.  Returns 0 (allow, possibly redirected: only if
 * @addr_reg != SYSARG_NUM, i.e. the address is in a register we can replace) or -FW_DENY_ERRNO.  */
static int fw_check(Tracee *tracee, int fd, const char *op,
		    word_t address, word_t length, Reg addr_reg, Reg len_reg,
		    const uint8_t *payload, size_t payload_len,
		    int *dgram_slot_out)
{
	Answer answer;
	unsigned long seq;
	struct sockaddr_storage ss;
	char ip[INET6_ADDRSTRLEN];
	char cmdline[FW_MAX_FIELD];
	char request[8 * FW_MAX_FIELD];
	const char *exe;
	size_t cmdline_len, pos;
	unsigned int port;
	int family;

	if (address == 0 || length < sizeof(sa_family_t))
		return 0;
	if (length > sizeof(ss))
		length = sizeof(ss);

	memset(&ss, 0, sizeof(ss));
	if (read_data(tracee, &ss, address, length) < 0)
		return 0;   /* unreadable: let the kernel report EFAULT */

	if (ss.ss_family == AF_INET && length >= sizeof(struct sockaddr_in)) {
		const struct sockaddr_in *in = (const struct sockaddr_in *) &ss;
		inet_ntop(AF_INET, &in->sin_addr, ip, sizeof(ip));
		port = ntohs(in->sin_port);
		family = 4;
	}
	else if (ss.ss_family == AF_INET6 && length >= sizeof(struct sockaddr_in6)) {
		const struct sockaddr_in6 *in6 = (const struct sockaddr_in6 *) &ss;
		inet_ntop(AF_INET6, &in6->sin6_addr, ip, sizeof(ip));
		port = ntohs(in6->sin6_port);
		family = 6;
	}
	else
		return 0;   /* AF_UNIX, AF_NETLINK, ...: not network traffic */

	exe = tracee->exe != NULL ? tracee->exe : "?";
	cmdline_len = fw_read_cmdline(tracee->pid, cmdline, sizeof(cmdline));

	seq = ++fw_seq;
	pos = (size_t) snprintf(request, sizeof(request), "Q\t%lu\t%s\t%d\t",
				seq, op, (int) tracee->pid);
	pos = fw_escape(request, sizeof(request), pos, exe, strlen(exe));
	request[pos++] = '\t';
	pos = fw_escape(request, sizeof(request), pos, cmdline, cmdline_len);
	pos += (size_t) snprintf(request + pos, sizeof(request) - pos, "\t%d\t%s\t%u\n",
				family, ip, port);

	if (dgram_slot_out != NULL)
		*dgram_slot_out = -1;

	answer = fw_ask(tracee, request, pos, seq);
	if (answer.verdict == 'D')
		return -FW_DENY_ERRNO;
	if (answer.verdict == 'R' && addr_reg != SYSARG_NUM) {
		struct sockaddr_storage redirected;
		socklen_t redirected_len = 0;
		int status = fw_redirect(tracee, family, &answer, addr_reg, len_reg,
					 &redirected, &redirected_len);
		if (status != 0)
			return status;

		if (strcmp(op, "connect") == 0) {
			(void) fw_record_conn(tracee->pid, fd,
					      (const struct sockaddr *) &ss, (socklen_t) length,
					      (const struct sockaddr *) &redirected, redirected_len);
		}
		else if (port == 53 && payload != NULL && payload_len >= FW_DNS_HDR) {
			uint16_t dns_id, qlen;
			uint8_t question[FW_DNS_QMAX];

			if (fw_parse_dns(payload, payload_len, 0, &dns_id, question, &qlen) == 0 &&
			    fw_normalize_question(question, qlen) == 0) {
				int slot = fw_record_dgram(tracee, fd,
							   (const struct sockaddr *) &ss, (socklen_t) length,
							   (const struct sockaddr *) &redirected, redirected_len,
							   dns_id, question, qlen);
				if (dgram_slot_out != NULL)
					*dgram_slot_out = slot;
			}
		}
		return 0;
	}
	if (answer.verdict == 'A' && strcmp(op, "connect") == 0)
		fw_mark_connect_a(tracee->pid, fd);
	return 0;
}

/* ------------------------------------------------------------- msghdr(s) */

static word_t fw_get_word(const Tracee *tracee, const uint8_t *data)
{
	if (sizeof_word(tracee) == 8) {
		uint64_t v;
		memcpy(&v, data, 8);
		return (word_t) v;
	}
	else {
		uint32_t v;
		memcpy(&v, data, 4);
		return (word_t) v;
	}
}

/* struct msghdr starts with msg_name (a pointer) then msg_namelen.  */
static int fw_check_msghdr(Tracee *tracee, int fd, const char *op, word_t msghdr)
{
	const size_t w = sizeof_word(tracee);
	uint8_t buf[16];
	uint32_t namelen;

	if (read_data(tracee, buf, msghdr, 2 * w) < 0)
		return 0;
	memcpy(&namelen, buf + w, sizeof(namelen));
	return fw_check(tracee, fd, op, fw_get_word(tracee, buf), namelen,
			SYSARG_NUM, SYSARG_NUM, NULL, 0, NULL);
}

/* ------------------------------------------------------------- callback */

int firewall_callback(Extension *extension, ExtensionEvent event, intptr_t data1, intptr_t data2 UNUSED)
{
	switch (event) {
	case INITIALIZATION: {
		const char *path = (const char *) data1;

		if (path == NULL || path[0] == '\0' || strlen(path) >= sizeof(fw_path))
			return -1;
		strcpy(fw_path, path);
		extension->filtered_sysnums = filtered_sysnums;
		return 0;
	}

	case INHERIT_PARENT:
		/* Every tracee is firewalled, with the same configuration.  */
		return 0;

	case SYSCALL_ENTER_START: {
		Tracee *tracee = TRACEE(extension);

		switch (get_sysnum(tracee, CURRENT)) {
		case PR_connect:
			return fw_check(tracee,
					(int) peek_reg(tracee, CURRENT, SYSARG_1),
					"connect",
					peek_reg(tracee, CURRENT, SYSARG_2),
					(word_t) (uint32_t) peek_reg(tracee, CURRENT, SYSARG_3),
					SYSARG_2, SYSARG_3, NULL, 0, NULL);

		case PR_sendto: {
			uint8_t pl[FW_DNS_PKT];
			size_t pln = 0;
			word_t paddr = peek_reg(tracee, CURRENT, SYSARG_2);
			word_t plen  = peek_reg(tracee, CURRENT, SYSARG_3);
			int slot = -1;
			int status;

			if (paddr != 0 && plen >= FW_DNS_HDR) {
				size_t to_read = plen < sizeof(pl) ? (size_t) plen : sizeof(pl);
				if (read_data(tracee, pl, paddr, to_read) >= 0)
					pln = to_read;
			}
			status = fw_check(tracee,
					  (int) peek_reg(tracee, CURRENT, SYSARG_1),
					  "sendto",
					  peek_reg(tracee, CURRENT, SYSARG_5),
					  (word_t) (uint32_t) peek_reg(tracee, CURRENT, SYSARG_6),
					  SYSARG_5, SYSARG_6,
					  pln > 0 ? pl : NULL, pln,
					  &slot);
			if (slot >= 0)
				(void) fw_send_save(tracee, tracee->pid, slot, fw_dgrams[slot].gen);
			return status;
		}

		case PR_sendmsg:
			return fw_check_msghdr(tracee,
					(int) peek_reg(tracee, CURRENT, SYSARG_1),
					"sendmsg",
					peek_reg(tracee, CURRENT, SYSARG_2));

		case PR_sendmmsg: {
			/* struct mmsghdr is a struct msghdr (7 words) + msg_len.  */
			const size_t size = 8 * sizeof_word(tracee);
			word_t vector = peek_reg(tracee, CURRENT, SYSARG_2);
			word_t vlen   = (word_t) (uint32_t) peek_reg(tracee, CURRENT, SYSARG_3);
			word_t i;

			if (vlen > FW_MAX_VLEN)
				vlen = FW_MAX_VLEN;
			for (i = 0; i < vlen; i++) {
				int status = fw_check_msghdr(tracee,
						(int) peek_reg(tracee, CURRENT, SYSARG_1),
						"sendmmsg",
						vector + i * size);
				if (status < 0)
					return status;
			}
			return 0;
		}

		case PR_recvfrom:
			fw_cap_save_from_addrlen(tracee, PR_recvfrom, SYSARG_6);
			return 0;

		case PR_recvmsg:
			fw_cap_save_from_msghdr(tracee, PR_recvmsg, SYSARG_2);
			return 0;

		case PR_getpeername:
			fw_cap_save_from_addrlen(tracee, PR_getpeername, SYSARG_3);
			return 0;

		case PR_close:
			fw_remove_fd(tracee->pid,
				     (int) peek_reg(tracee, CURRENT, SYSARG_1));
			return 0;

		default:
			return 0;
		}
	}

	case SYSCALL_EXIT_END: {
		Tracee *tracee = TRACEE(extension);
		intptr_t ret = fw_result(tracee);

		switch (get_sysnum(tracee, ORIGINAL)) {
		case PR_connect: {
			int ok = (ret >= 0) || (ret == -EINPROGRESS);
			fw_commit_conn(tracee->pid,
				       (int) peek_reg(tracee, ORIGINAL, SYSARG_1),
				       ok);
			return 0;
		}

		case PR_sendto: {
			int slot = fw_send_take(tracee->pid);
			if (slot >= 0 && slot < FW_MAX_DGRAM) {
				if (ret > 0) {
					fw_dgrams[slot].pending = 0;
				} else {
					fw_dgrams[slot].consumed = 1;
					fw_dgrams[slot].pending = 0;
					fw_dgrams[slot].orig_len = 0;
				}
			}
			return 0;
		}

		case PR_recvfrom: {
			int fd = (int) peek_reg(tracee, ORIGINAL, SYSARG_1);
			word_t addr = peek_reg(tracee, ORIGINAL, SYSARG_5);
			word_t addrlen = peek_reg(tracee, ORIGINAL, SYSARG_6);
			word_t buf = peek_reg(tracee, ORIGINAL, SYSARG_2);
			socklen_t cap = fw_cap_take(tracee->pid, PR_recvfrom);
			uint8_t pl[FW_DNS_PKT];
			size_t pln = 0;

			if (ret > 0 && buf != 0) {
				size_t to_read = (size_t) ret < sizeof(pl)
					? (size_t) ret : sizeof(pl);
				if (read_data(tracee, pl, buf, to_read) >= 0)
					pln = to_read;
			}
			fw_restore_dgram(tracee, fd, addr, cap, addrlen, pl, pln);
			return 0;
		}

		case PR_recvmsg: {
			const size_t w = sizeof_word(tracee);
			uint8_t buf[16];
			word_t msghdr = peek_reg(tracee, ORIGINAL, SYSARG_2);
			socklen_t cap = fw_cap_take(tracee->pid, PR_recvmsg);
			uint8_t pl[FW_DNS_PKT];
			size_t pln = 0;

			if (read_data(tracee, buf, msghdr, 2 * w) < 0)
				return 0;
			if (ret > 0) {
				pln = fw_read_first_iovec(tracee, msghdr, pl, sizeof(pl));
				if (pln > (size_t) ret)
					pln = (size_t) ret;
			}
			fw_restore_dgram(tracee,
					 (int) peek_reg(tracee, ORIGINAL, SYSARG_1),
					 fw_get_word(tracee, buf), cap,
					 msghdr + w, pl, pln);
			return 0;
		}

		case PR_getpeername: {
			socklen_t cap = fw_cap_take(tracee->pid, PR_getpeername);
			fw_restore_conn(tracee,
					(int) peek_reg(tracee, ORIGINAL, SYSARG_1),
					peek_reg(tracee, ORIGINAL, SYSARG_2), cap,
					peek_reg(tracee, ORIGINAL, SYSARG_3));
			return 0;
		}

		default:
			return 0;
		}
	}

	default:
		return 0;
	}
}
