#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <errno.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/un.h>
#include "extension/extension.h"
#include "tracee/tracee.h"
#include "tracee/reg.h"
#include "syscall/sysnum.h"
#include "cli/note.h"

static Tracee g_tracee;
static word_t g_regs[8];
static Sysnum g_sysnum;

/* ---- stubs for the rest of PRoot ---- */
void *talloc_parent(const void *p) { (void)p; return &g_tracee; }
void *talloc_zero_size(const void *c, size_t s) { (void)c; return calloc(1, s); }
void *talloc_strdup(const void *c, const char *p) { (void)c; return strdup(p); }
int talloc_free(void *p) { (void)p; return 0; }
Sysnum get_sysnum(const Tracee *t, RegVersion v) { (void)t; (void)v; return g_sysnum; }
word_t peek_reg(const Tracee *t, RegVersion v, Reg r) { (void)t; (void)v; return g_regs[r]; }
int read_data(const Tracee *t, void *dest, word_t src, word_t size) { (void)t; if (src == 1) return -EFAULT; memcpy(dest, (void *)src, size); return 0; }
void note(const Tracee *t, Severity s, Origin o, const char *m, ...) { (void)t;(void)s;(void)o; va_list a; va_start(a, m); fprintf(stderr, "NOTE: "); vfprintf(stderr, m, a); fprintf(stderr, "\n"); va_end(a); }

static Extension ext;
static int run(const char *name, Sysnum n, word_t a1, word_t a2, word_t a3, word_t a5, word_t a6)
{
	g_sysnum = n; g_regs[SYSARG_1] = a1; g_regs[SYSARG_2] = a2; g_regs[SYSARG_3] = a3; g_regs[SYSARG_5] = a5; g_regs[SYSARG_6] = a6;
	int rc = firewall_callback(&ext, SYSCALL_ENTER_START, 0, 0);
	printf("RESULT %s %d\n", name, rc); fflush(stdout);
	return rc;
}

static struct sockaddr_in v4(const char *ip, int port) { struct sockaddr_in s = {0}; s.sin_family = AF_INET; s.sin_port = htons(port); inet_pton(AF_INET, ip, &s.sin_addr); return s; }

int main(int argc, char **argv)
{
	(void)argc;
	g_tracee.pid = getpid();
	g_tracee.exe = "/usr/bin/cu\trl\n";
	if (firewall_callback(&ext, INITIALIZATION, (intptr_t)argv[1], 0) < 0) { printf("INIT FAILED\n"); return 1; }
	if (ext.filtered_sysnums == NULL) { printf("NO FILTER\n"); return 1; }

	struct sockaddr_in a = v4("93.184.216.34", 80), b = v4("1.2.3.4", 443);
	struct sockaddr_in6 c6 = {0}; c6.sin6_family = AF_INET6; c6.sin6_port = htons(53); inet_pton(AF_INET6, "2001:db8::1", &c6.sin6_addr);
	struct sockaddr_un un = {0}; un.sun_family = AF_UNIX; strcpy(un.sun_path, "/tmp/x");

	run("connect_allow", PR_connect, 3, (word_t)&a, sizeof a, 0, 0);
	run("connect_deny", PR_connect, 3, (word_t)&b, sizeof b, 0, 0);
	run("connect_v6", PR_connect, 3, (word_t)&c6, sizeof c6, 0, 0);
	run("connect_unix", PR_connect, 3, (word_t)&un, sizeof un, 0, 0);
	run("connect_short", PR_connect, 3, (word_t)&a, 4, 0, 0);
	run("connect_efault", PR_connect, 3, 1, sizeof a, 0, 0);
	run("sendto_noaddr", PR_sendto, 3, 0, 0, 0, 0);
	run("sendto_addr", PR_sendto, 3, 0, 0, (word_t)&a, sizeof a);

	/* sendmsg: msghdr = name, namelen, ... (7 words) */
	word_t hdr[7] = {0}; hdr[0] = (word_t)&a; ((uint32_t *)&hdr[1])[0] = sizeof a;
	run("sendmsg", PR_sendmsg, 3, (word_t)hdr, 0, 0, 0);
	word_t hdr0[7] = {0};
	run("sendmsg_noname", PR_sendmsg, 3, (word_t)hdr0, 0, 0, 0);

	/* sendmmsg: 3 mmsghdr (8 words), the 2nd goes to 1.2.3.4:443 (denied), the 3rd must not be asked */
	word_t vec[24] = {0};
	vec[0] = (word_t)&a; ((uint32_t *)&vec[1])[0] = sizeof a;
	vec[8] = (word_t)&b; ((uint32_t *)&vec[9])[0] = sizeof b;
	vec[16] = (word_t)&a; ((uint32_t *)&vec[17])[0] = sizeof a;
	run("sendmmsg", PR_sendmmsg, 3, (word_t)vec, 3, 0, 0);

	run("after_unknown_answer", PR_connect, 3, (word_t)&a, sizeof a, 0, 0);   /* server answers X */
	run("after_server_drop", PR_connect, 3, (word_t)&a, sizeof a, 0, 0);       /* server closes after replying: next one must reconnect */
	run("after_server_drop2", PR_connect, 3, (word_t)&a, sizeof a, 0, 0);
	printf("READY_FOR_KILL\n"); fflush(stdout);
	char buf[4]; if (fgets(buf, sizeof buf, stdin) == NULL) return 1;       /* wait for the test to remove the server */
	run("server_gone", PR_connect, 3, (word_t)&a, sizeof a, 0, 0);
	run("other_sysnum", PR_open, 3, (word_t)&a, sizeof a, 0, 0);
	return 0;
}
