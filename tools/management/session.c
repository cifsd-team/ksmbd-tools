// SPDX-License-Identifier: GPL-2.0-or-later
/*
 *   Copyright (C) 2018 Samsung Electronics Co., Ltd.
 *
 *   linux-cifsd-devel@lists.sourceforge.net
 */

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <glib.h>

#include "linux/ksmbd_server.h"
#include "management/session.h"
#include "management/share.h"
#include "management/tree_conn.h"
#include "management/user.h"
#include "tools.h"

static GHashTable	*sessions_table;
static GRWLock		sessions_table_lock;

static void kill_ksmbd_session(struct ksmbd_session *sess)
{
	g_list_free_full(sess->tree_conns, (GDestroyNotify)tcm_tree_conn_free);
	put_ksmbd_user(sess->user);
	g_rw_lock_clear(&sess->update_lock);
	g_free(sess);
}

static struct ksmbd_session *new_ksmbd_session(unsigned long long id,
					       struct ksmbd_user *user)
{
	struct ksmbd_session *sess;

	sess = g_try_malloc0(sizeof(struct ksmbd_session));
	if (!sess)
		return NULL;

	g_rw_lock_init(&sess->update_lock);
	sess->ref_counter = 1;
	sess->id = id;
	sess->user = user;
	return sess;
}

static void sm_clear_sessions(void)
{
	struct ksmbd_session *sess;
	GHashTableIter iter;

	ghash_for_each(sess, sessions_table, iter)
		kill_ksmbd_session(sess);
}

/*
 * References are taken and dropped with sessions_table_lock held, so a session
 * found in the table is always alive.
 */
static void __get_session(struct ksmbd_session *sess)
{
	g_rw_lock_writer_lock(&sess->update_lock);
	sess->ref_counter++;
	g_rw_lock_writer_unlock(&sess->update_lock);
}

static void __put_session(struct ksmbd_session *sess)
{
	int drop;

	g_rw_lock_writer_lock(&sessions_table_lock);
	g_rw_lock_writer_lock(&sess->update_lock);
	drop = !--sess->ref_counter;
	g_rw_lock_writer_unlock(&sess->update_lock);
	if (drop)
		g_hash_table_remove(sessions_table, &sess->id);
	g_rw_lock_writer_unlock(&sessions_table_lock);

	if (drop)
		kill_ksmbd_session(sess);
}

static struct ksmbd_session *__sm_lookup_session(unsigned long long id)
{
	struct ksmbd_session *sess;

	sess = g_hash_table_lookup(sessions_table, &id);
	if (sess)
		__get_session(sess);
	return sess;
}

static struct ksmbd_session *sm_lookup_session(unsigned long long id)
{
	struct ksmbd_session *sess;

	g_rw_lock_reader_lock(&sessions_table_lock);
	sess = __sm_lookup_session(id);
	g_rw_lock_reader_unlock(&sessions_table_lock);
	return sess;
}

int sm_get_quota_context(unsigned long long sess_id,
			 unsigned long long tree_id,
			 struct ksmbd_share **share, uid_t *uid,
			 unsigned int *flags)
{
	struct ksmbd_session *sess;
	GList *entry;
	int ret = -ENOENT;

	sess = sm_lookup_session(sess_id);
	if (!sess)
		return ret;
	g_rw_lock_reader_lock(&sess->update_lock);
	for (entry = sess->tree_conns; entry; entry = entry->next) {
		struct ksmbd_tree_conn *conn = entry->data;

		if (conn->id != tree_id)
			continue;
		*share = get_ksmbd_share(conn->share);
		if (!*share)
			break;
		*flags = conn->flags;
		g_rw_lock_reader_lock(&sess->user->update_lock);
		*uid = sess->user->uid;
		g_rw_lock_reader_unlock(&sess->user->update_lock);
		ret = 0;
		break;
	}
	g_rw_lock_reader_unlock(&sess->update_lock);
	__put_session(sess);
	return ret;
}

/*
 * Take a reference on the session, creating it if the session limit allows.
 * On success the user reference is consumed, and the session reference must be
 * passed to sm_bind_tree_conn() or dropped with sm_release_session().
 */
int sm_reserve_session(unsigned long long id,
		       struct ksmbd_user *user,
		       struct ksmbd_session **session)
{
	struct ksmbd_session *sess;
	int ret = 0;

	g_rw_lock_writer_lock(&sessions_table_lock);
	sess = __sm_lookup_session(id);
	if (!sess) {
		if (g_hash_table_size(sessions_table) >=
		    (guint)global_conf.sessions_cap) {
			ret = -ENOSPC;
			goto out_unlock;
		}
		sess = new_ksmbd_session(id, user);
		if (!sess) {
			ret = -ENOMEM;
			goto out_unlock;
		}
		g_hash_table_insert(sessions_table, &sess->id, sess);
		user = NULL;
	}
out_unlock:
	g_rw_lock_writer_unlock(&sessions_table_lock);
	if (ret)
		return ret;

	/* An existing session already holds its own user reference. */
	put_ksmbd_user(user);
	*session = sess;
	return 0;
}

void sm_release_session(struct ksmbd_session *sess)
{
	__put_session(sess);
}

/* The session takes over tree_conn, which keeps the caller's reference. */
void sm_bind_tree_conn(struct ksmbd_session *sess,
		       struct ksmbd_tree_conn *tree_conn)
{
	g_rw_lock_writer_lock(&sess->update_lock);
	sess->tree_conns = g_list_insert(sess->tree_conns, tree_conn, -1);
	g_rw_lock_writer_unlock(&sess->update_lock);
}

static int lookup_tree_conn(const struct ksmbd_tree_conn *tree_conn,
			    const struct ksmbd_tree_conn *dummy)
{
	return !(tree_conn->id == dummy->id);
}

int sm_handle_tree_disconnect(unsigned long long sess_id,
			      unsigned long long tree_conn_id)
{
	struct ksmbd_tree_conn dummy;
	struct ksmbd_session *sess;
	GList *tc_list;

	sess = sm_lookup_session(sess_id);
	if (!sess)
		return 0;

	g_rw_lock_writer_lock(&sess->update_lock);
	dummy.id = tree_conn_id;
	tc_list = g_list_find_custom(sess->tree_conns,
				     &dummy,
				     (GCompareFunc)lookup_tree_conn);
	if (tc_list) {
		struct ksmbd_tree_conn *tree_conn;

		tree_conn = (struct ksmbd_tree_conn *)tc_list->data;
		sess->tree_conns = g_list_remove(sess->tree_conns, tree_conn);
		sess->ref_counter--;
		tcm_tree_conn_free(tree_conn);
	}
	g_rw_lock_writer_unlock(&sess->update_lock);

	__put_session(sess);
	return 0;
}

unsigned int sm_session_count(void)
{
	unsigned int count;

	if (!sessions_table)
		return 0;

	g_rw_lock_reader_lock(&sessions_table_lock);
	count = g_hash_table_size(sessions_table);
	g_rw_lock_reader_unlock(&sessions_table_lock);
	return count;
}

void sm_destroy(void)
{
	if (sessions_table) {
		sm_clear_sessions();
		g_hash_table_destroy(sessions_table);
		sessions_table = NULL;
	}
}

void sm_init(void)
{
	if (!sessions_table)
		sessions_table = g_hash_table_new(g_int64_hash, g_int64_equal);
}
