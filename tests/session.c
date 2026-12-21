// SPDX-License-Identifier: GPL-2.0-or-later
#include "tools.h"

#include <errno.h>
#include <string.h>
#include <glib.h>
#include <linux/ksmbd_server.h>
#include "management/session.h"
#include "management/share.h"
#include "management/tree_conn.h"
#include "management/user.h"

#define NR_THREADS	4
#define NR_ROUNDS	2000

struct smbconf_global global_conf;
int log_level = -1;

struct session_fixture {
	struct ksmbd_share share;
	struct ksmbd_user user;
	/* Outstanding references and connections, updated by the stubs. */
	int share_refs, share_conns, user_refs;
	/* Number of times the share was opened, successfully or not. */
	int share_opens;
	int user_denied, share_full;
};

/* Fixture of the running test, for the stubs below. */
static struct session_fixture *fx;

static GMutex barrier_lock;
static GCond barrier_cond;
static unsigned int barrier_waiting, barrier_round;

/* Block until all NR_THREADS threads have arrived. */
static void barrier_wait(void)
{
	unsigned int round;

	g_mutex_lock(&barrier_lock);
	round = barrier_round;
	if (++barrier_waiting == NR_THREADS) {
		barrier_waiting = 0;
		barrier_round++;
		g_cond_broadcast(&barrier_cond);
	} else {
		while (round == barrier_round)
			g_cond_wait(&barrier_cond, &barrier_lock);
	}
	g_mutex_unlock(&barrier_lock);
}

void __pr_log(int level, const char *fmt, ...)
{
}

const char *get_tool_name(void)
{
	return "session-test";
}

struct ksmbd_share *get_ksmbd_share(struct ksmbd_share *s)
{
	g_atomic_int_inc(&fx->share_refs);
	return s;
}

void put_ksmbd_share(struct ksmbd_share *s)
{
	if (s)
		g_atomic_int_add(&fx->share_refs, -1);
}

struct ksmbd_share *shm_lookup_share(char *name)
{
	return strcmp(name, "share") ? NULL : get_ksmbd_share(&fx->share);
}

int shm_open_connection(struct ksmbd_share *s)
{
	/* Like the real one, a refused open still has to be closed. */
	g_atomic_int_inc(&fx->share_opens);
	g_atomic_int_inc(&fx->share_conns);
	return fx->share_full ? -EINVAL : 0;
}

int shm_close_connection(struct ksmbd_share *s)
{
	if (s)
		g_atomic_int_add(&fx->share_conns, -1);
	return 0;
}

int shm_lookup_hosts_map(struct ksmbd_share *s, enum share_hosts map,
			 char *host)
{
	return -EINVAL;
}

int shm_lookup_users_map(struct ksmbd_share *s, enum share_users map,
			 char *name)
{
	if (map == KSMBD_SHARE_VALID_USERS_MAP && fx->user_denied)
		return -ENOENT;
	return -EINVAL;
}

struct ksmbd_user *usm_lookup_user(char *name)
{
	g_atomic_int_inc(&fx->user_refs);
	return &fx->user;
}

void put_ksmbd_user(struct ksmbd_user *u)
{
	if (u)
		g_atomic_int_add(&fx->user_refs, -1);
}

static int tree_connect(unsigned long long sess_id, unsigned long long id,
			const char *name)
{
	struct ksmbd_tree_connect_request req = {
		.session_id = sess_id,
		.connect_id = id,
	};
	struct ksmbd_tree_connect_response resp = { 0 };
	int ret;

	strcpy((char *)req.account, "user");
	strcpy((char *)req.share, name);
	ret = tcm_handle_tree_connect(&req, &resp);
	g_assert_cmpint(!ret, ==, resp.status == KSMBD_TREE_CONN_STATUS_OK);
	return resp.status;
}

static void assert_idle(void)
{
	g_assert_cmpuint(sm_session_count(), ==, 0);
	g_assert_cmpint(fx->share_refs, ==, 0);
	g_assert_cmpint(fx->share_conns, ==, 0);
	g_assert_cmpint(fx->user_refs, ==, 0);
}

static void set_up(struct session_fixture *fixture, gconstpointer data)
{
	fx = fixture;
	g_rw_lock_init(&fixture->share.update_lock);
	g_rw_lock_init(&fixture->user.update_lock);
	sm_init();
}

static void tear_down(struct session_fixture *fixture, gconstpointer data)
{
	sm_destroy();
	assert_idle();
	g_rw_lock_clear(&fixture->share.update_lock);
	g_rw_lock_clear(&fixture->user.update_lock);
	fx = NULL;
}

static void test_refused_connects_keep_capacity(struct session_fixture *fixture,
						gconstpointer data)
{
	int i;

	global_conf.sessions_cap = 2;
	for (i = 0; i < 10; i++)
		g_assert_cmpint(tree_connect(1, i, "missing"), ==,
				KSMBD_TREE_CONN_STATUS_NO_SHARE);
	fx->user_denied = 1;
	for (i = 0; i < 10; i++)
		g_assert_cmpint(tree_connect(1, i, "share"), ==,
				KSMBD_TREE_CONN_STATUS_INVALID_USER);
	fx->user_denied = 0;
	assert_idle();
	g_assert_cmpint(fx->share_opens, ==, 0);

	g_assert_cmpint(tree_connect(1, 1, "share"), ==,
			KSMBD_TREE_CONN_STATUS_OK);
	tcm_handle_tree_disconnect(1, 1);
	assert_idle();
}

static void test_capacity_counts_sessions(struct session_fixture *fixture,
					  gconstpointer data)
{
	int i;

	global_conf.sessions_cap = 2;

	/* Several trees on one session use a single slot. */
	for (i = 0; i < 5; i++)
		g_assert_cmpint(tree_connect(1, i, "share"), ==,
				KSMBD_TREE_CONN_STATUS_OK);
	g_assert_cmpint(fx->user_refs, ==, 1);
	for (i = 0; i < 5; i++)
		tcm_handle_tree_disconnect(1, i);
	assert_idle();

	/* Closing them must not raise the limit. */
	g_assert_cmpint(tree_connect(1, 1, "share"), ==,
			KSMBD_TREE_CONN_STATUS_OK);
	g_assert_cmpint(tree_connect(2, 1, "share"), ==,
			KSMBD_TREE_CONN_STATUS_OK);
	g_assert_cmpint(tree_connect(3, 1, "share"), ==,
			KSMBD_TREE_CONN_STATUS_TOO_MANY_SESSIONS);
	g_assert_cmpint(fx->share_refs, ==, 2);
	g_assert_cmpint(fx->share_conns, ==, 2);
	/* The refused one must not have used a share connection, even briefly. */
	g_assert_cmpint(fx->share_opens, ==, 7);
	g_assert_cmpint(fx->user_refs, ==, 2);

	/* A full table still accepts trees on existing sessions. */
	g_assert_cmpint(tree_connect(2, 2, "share"), ==,
			KSMBD_TREE_CONN_STATUS_OK);
	tcm_handle_tree_disconnect(2, 2);

	tcm_handle_tree_disconnect(1, 1);
	g_assert_cmpint(tree_connect(3, 1, "share"), ==,
			KSMBD_TREE_CONN_STATUS_OK);
	tcm_handle_tree_disconnect(2, 1);
	tcm_handle_tree_disconnect(3, 1);
	assert_idle();
}

static void test_full_share_releases_session(struct session_fixture *fixture,
					     gconstpointer data)
{
	global_conf.sessions_cap = 1;

	/* A session created for the refused connect goes away again. */
	fx->share_full = 1;
	g_assert_cmpint(tree_connect(1, 1, "share"), ==,
			KSMBD_TREE_CONN_STATUS_TOO_MANY_CONNS);
	assert_idle();

	/* An existing session stays, with its other trees. */
	fx->share_full = 0;
	g_assert_cmpint(tree_connect(2, 1, "share"), ==,
			KSMBD_TREE_CONN_STATUS_OK);
	fx->share_full = 1;
	g_assert_cmpint(tree_connect(2, 2, "share"), ==,
			KSMBD_TREE_CONN_STATUS_TOO_MANY_CONNS);
	g_assert_cmpuint(sm_session_count(), ==, 1);
	g_assert_cmpint(fx->share_refs, ==, 1);
	g_assert_cmpint(fx->share_conns, ==, 1);
	g_assert_cmpint(fx->user_refs, ==, 1);
	tcm_handle_tree_disconnect(2, 1);
	assert_idle();
}

static gpointer connect_thread(gpointer data)
{
	unsigned long long id = GPOINTER_TO_UINT(data);
	int i;

	for (i = 0; i < NR_ROUNDS; i++) {
		/* All threads race to create the same session. */
		barrier_wait();
		g_assert_cmpint(tree_connect(1000 + i, id, "share"), ==,
				KSMBD_TREE_CONN_STATUS_OK);
		barrier_wait();
		if (id == 1) {
			g_assert_cmpuint(sm_session_count(), ==, 1);
			g_assert_cmpint(g_atomic_int_get(&fx->share_conns), ==,
					NR_THREADS);
		}
		/* Then race the last disconnects against a new connect. */
		barrier_wait();
		tcm_handle_tree_disconnect(1000 + i, id);
		g_assert_cmpint(tree_connect(1000 + i, id, "share"), ==,
				KSMBD_TREE_CONN_STATUS_OK);
		tcm_handle_tree_disconnect(1000 + i, id);
		barrier_wait();
		if (id == 1)
			assert_idle();
	}
	return NULL;
}

static void test_parallel_connects(struct session_fixture *fixture,
				   gconstpointer data)
{
	GThread *threads[NR_THREADS];
	unsigned int i;

	global_conf.sessions_cap = 1;
	for (i = 0; i < NR_THREADS; i++)
		threads[i] = g_thread_new("connect", connect_thread,
					  GUINT_TO_POINTER(i + 1));
	for (i = 0; i < NR_THREADS; i++)
		g_thread_join(threads[i]);
}

/* Teardown releases whatever the sessions still own. */
static void test_destroy(struct session_fixture *fixture,
			 gconstpointer data)
{
	global_conf.sessions_cap = 1;
	g_assert_cmpint(tree_connect(1, 1, "share"), ==,
			KSMBD_TREE_CONN_STATUS_OK);
	sm_destroy();
	assert_idle();
}

#define ADD_TEST(path, func) \
	g_test_add(path, struct session_fixture, NULL, set_up, func, tear_down)

int main(int argc, char **argv)
{
	g_test_init(&argc, &argv, NULL);
	ADD_TEST("/session/refused-connects",
		 test_refused_connects_keep_capacity);
	ADD_TEST("/session/capacity", test_capacity_counts_sessions);
	ADD_TEST("/session/full-share", test_full_share_releases_session);
	ADD_TEST("/session/parallel-connects", test_parallel_connects);
	ADD_TEST("/session/destroy", test_destroy);
	return g_test_run();
}
