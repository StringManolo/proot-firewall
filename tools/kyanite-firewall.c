/*
 * kyanite-firewall: the command that Kyanite Android makes available inside an environment (when the user turns it on in
 * Settings > Firewall) to read the connection log and manage the firewall rules from scripts.
 *
 * This client is deliberately dumb. It sends its arguments to the app over a unix socket and prints what comes back; every
 * command is implemented in the app, so they improve with the app and this binary never has to change.
 *
 *   client -> app : one line, the arguments separated by TAB (backslash, tab and newline escaped as \\ \t \n)
 *   app -> client : frames [type 1 byte][length 4 bytes big endian][payload]
 *        'O' stdout   'E' stderr   'X' exit status (decimal text, last frame)
 *        'I' send your stdin now (the client copies stdin to the app and closes its side)
 *
 * The socket is /run/kyanite-firewall.sock (bind-mounted by proot only while the setting is on); KYANITE_FIREWALL_SOCK
 * overrides it for tests.
 *
 * This program is free software; you can redistribute it and/or modify it under the terms of the GNU General Public
 * License as published by the Free Software Foundation; either version 2 of the License, or (at your option) any later
 * version.
 */
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#define DEFAULT_SOCK "/run/kyanite-firewall.sock"

static int write_all(int fd, const void *buf, size_t len)
{
	const char *p = buf;
	while (len > 0) {
		ssize_t n = write(fd, p, len);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		p += n;
		len -= (size_t) n;
	}
	return 0;
}

static int read_full(int fd, void *buf, size_t len)
{
	char *p = buf;
	while (len > 0) {
		ssize_t n = read(fd, p, len);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (n == 0)
			return -1;
		p += n;
		len -= (size_t) n;
	}
	return 0;
}

static int send_args(int fd, int argc, char **argv)
{
	int i;
	for (i = 1; i < argc; i++) {
		const char *s;
		if (i > 1 && write_all(fd, "\t", 1) < 0)
			return -1;
		for (s = argv[i]; *s; s++) {
			const char *e = NULL;
			if (*s == '\\')
				e = "\\\\";
			else if (*s == '\t')
				e = "\\t";
			else if (*s == '\n')
				e = "\\n";
			if (write_all(fd, e ? e : s, e ? 2 : 1) < 0)
				return -1;
		}
	}
	return write_all(fd, "\n", 1);
}

/* The app asked for stdin (only "rules import" does): copy it, then close our side of the socket.  */
static void send_stdin(int fd)
{
	if (!isatty(0)) {
		char buf[8192];
		ssize_t n;
		while ((n = read(0, buf, sizeof(buf))) != 0) {
			if (n < 0) {
				if (errno == EINTR)
					continue;
				break;
			}
			if (write_all(fd, buf, (size_t) n) < 0)
				break;
		}
	}
	shutdown(fd, SHUT_WR);
}

int main(int argc, char **argv)
{
	const char *path = getenv("KYANITE_FIREWALL_SOCK");
	struct sockaddr_un sa;
	int fd;

	signal(SIGPIPE, SIG_IGN);
	if (path == NULL || path[0] == '\0')
		path = DEFAULT_SOCK;

	memset(&sa, 0, sizeof(sa));
	sa.sun_family = AF_UNIX;
	if (strlen(path) >= sizeof(sa.sun_path)) {
		fprintf(stderr, "kyanite-firewall: socket path too long\n");
		return 3;
	}
	strcpy(sa.sun_path, path);

	fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0 || connect(fd, (struct sockaddr *) &sa, sizeof(sa)) < 0) {
		fprintf(stderr, "kyanite-firewall: cannot reach Kyanite (%s).\n"
			"Is \"Add the kyanite-firewall command\" turned on in Kyanite > Settings > Firewall?\n",
			strerror(errno));
		return 3;
	}

	if (send_args(fd, argc, argv) < 0) {
		fprintf(stderr, "kyanite-firewall: cannot send the request\n");
		return 1;
	}

	for (;;) {
		unsigned char h[5];
		uint32_t len;
		char buf[8192];

		if (read_full(fd, h, sizeof(h)) < 0) {
			fprintf(stderr, "kyanite-firewall: Kyanite closed the connection\n");
			return 1;
		}
		len = ((uint32_t) h[1] << 24) | ((uint32_t) h[2] << 16) | ((uint32_t) h[3] << 8) | h[4];

		if (h[0] == 'I') {
			send_stdin(fd);
			continue;
		}

		/* O, E, X: stream the payload (it can be large: a log dump).  */
		{
			char *x = NULL;
			uint32_t got = 0;
			if (h[0] == 'X') {
				x = calloc(1, (size_t) len + 1);
				if (x == NULL)
					return 1;
			}
			while (len > 0) {
				size_t want = len < sizeof(buf) ? len : sizeof(buf);
				if (read_full(fd, buf, want) < 0) {
					fprintf(stderr, "kyanite-firewall: truncated answer\n");
					return 1;
				}
				if (h[0] == 'O')
					write_all(1, buf, want);
				else if (h[0] == 'E')
					write_all(2, buf, want);
				else if (x != NULL)
					memcpy(x + got, buf, want);
				got += (uint32_t) want;
				len -= (uint32_t) want;
			}
			if (h[0] == 'X') {
				int code = atoi(x);
				free(x);
				return code;
			}
		}
	}
}
