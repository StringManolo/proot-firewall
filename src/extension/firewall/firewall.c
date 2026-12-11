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

static const FilteredSysnum filtered_sysnums[] = {
	{ PR_connect,	0 },
	{ PR_sendto,	0 },
	{ PR_sendmsg,	0 },
	{ PR_sendmmsg,	0 },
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
static int fw_redirect(Tracee *tracee, int family, const Answer *a, Reg addr_reg, Reg len_reg)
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

	status = set_sysarg_data(tracee, data, size, addr_reg);
	if (status < 0)
		return -FW_DENY_ERRNO;
	poke_reg(tracee, len_reg, size);
	return 0;
}

/* Build the request for one destination and wait for the verdict.  Returns 0 (allow, possibly redirected: only if
 * @addr_reg != SYSARG_NUM, i.e. the address is in a register we can replace) or -FW_DENY_ERRNO.  */
static int fw_check(Tracee *tracee, const char *op, word_t address, word_t length, Reg addr_reg, Reg len_reg)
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

	answer = fw_ask(tracee, request, pos, seq);
	if (answer.verdict == 'D')
		return -FW_DENY_ERRNO;
	if (answer.verdict == 'R' && addr_reg != SYSARG_NUM)
		return fw_redirect(tracee, family, &answer, addr_reg, len_reg);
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
static int fw_check_msghdr(Tracee *tracee, const char *op, word_t msghdr)
{
	const size_t w = sizeof_word(tracee);
	uint8_t buf[16];
	uint32_t namelen;

	if (read_data(tracee, buf, msghdr, 2 * w) < 0)
		return 0;
	memcpy(&namelen, buf + w, sizeof(namelen));
	return fw_check(tracee, op, fw_get_word(tracee, buf), namelen, SYSARG_NUM, SYSARG_NUM);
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
			return fw_check(tracee, "connect",
					peek_reg(tracee, CURRENT, SYSARG_2),
					(word_t) (uint32_t) peek_reg(tracee, CURRENT, SYSARG_3),
					SYSARG_2, SYSARG_3);

		case PR_sendto:
			return fw_check(tracee, "sendto",
					peek_reg(tracee, CURRENT, SYSARG_5),
					(word_t) (uint32_t) peek_reg(tracee, CURRENT, SYSARG_6),
					SYSARG_5, SYSARG_6);

		case PR_sendmsg:
			return fw_check_msghdr(tracee, "sendmsg",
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
				int status = fw_check_msghdr(tracee, "sendmmsg", vector + i * size);
				if (status < 0)
					return status;
			}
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
