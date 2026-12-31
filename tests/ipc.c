// SPDX-License-Identifier: GPL-2.0-or-later
#include "tools.h"

#include <signal.h>
#include <unistd.h>
#include <glib.h>
#include <netlink/netlink.h>
#include "config_parser.h"
#include "ipc.h"
#include "worker.h"

struct smbconf_global global_conf;
int log_level = -1;
int ksmbd_health_status;

static int fds[2];
static volatile sig_atomic_t nr_signals;
static int nr_received;

void __pr_log(int level, const char *fmt, ...)
{
}

const char *get_tool_name(void)
{
	return "ipc-test";
}

void cp_group_kv_list_free(char **list)
{
}

int wp_ipc_msg_push(struct ksmbd_ipc_msg *msg)
{
	return 0;
}

int __wrap_nl_socket_get_fd(const struct nl_sock *sk);
int __wrap_nl_socket_get_fd(const struct nl_sock *sk)
{
	return fds[0];
}

int __wrap_nl_recvmsgs_default(struct nl_sock *sk);
int __wrap_nl_recvmsgs_default(struct nl_sock *sk)
{
	nr_received++;
	return 0;
}

static void handler(int signo)
{
	nr_signals++;
}

/* A signal which arrives before the wait must still interrupt it. */
static void test_pending_signal(void)
{
	struct sigaction act = { .sa_handler = handler };
	sigset_t blocked, waitset;

	/* Fail instead of hanging. */
	alarm(10);
	sigemptyset(&waitset);
	sigemptyset(&blocked);
	sigaddset(&blocked, SIGTERM);
	sigaction(SIGTERM, &act, NULL);
	pthread_sigmask(SIG_BLOCK, &blocked, NULL);
	g_assert_cmpint(pipe(fds), ==, 0);

	kill(getpid(), SIGTERM);
	g_assert_cmpint(nr_signals, ==, 0);
	g_assert_cmpint(ipc_process_event(&waitset), ==, 0);
	g_assert_cmpint(nr_signals, ==, 1);
	g_assert_cmpint(nr_received, ==, 0);

	/* It is blocked again afterwards, and messages are still received. */
	kill(getpid(), SIGTERM);
	g_assert_cmpint(nr_signals, ==, 1);
	pthread_sigmask(SIG_UNBLOCK, &blocked, NULL);
	g_assert_cmpint(nr_signals, ==, 2);

	g_assert_cmpint(write(fds[1], "", 1), ==, 1);
	g_assert_cmpint(ipc_process_event(&waitset), ==, 0);
	g_assert_cmpint(nr_received, ==, 1);
	close(fds[0]);
	close(fds[1]);
}

int main(int argc, char **argv)
{
	g_test_init(&argc, &argv, NULL);
	g_test_add_func("/ipc/pending-signal", test_pending_signal);
	return g_test_run();
}
