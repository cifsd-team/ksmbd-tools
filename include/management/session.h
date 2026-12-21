/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 *   Copyright (C) 2018 Samsung Electronics Co., Ltd.
 *
 *   linux-cifsd-devel@lists.sourceforge.net
 */

#ifndef __MANAGEMENT_TCONNECTION_H__
#define __MANAGEMENT_TCONNECTION_H__

#include <glib.h>
#include <sys/types.h>

struct ksmbd_user;
struct ksmbd_share;

int sm_get_quota_context(unsigned long long sess_id,
			 unsigned long long tree_id,
			 struct ksmbd_share **share, uid_t *uid,
			 unsigned int *flags);

struct ksmbd_session {
	unsigned long long	id;

	struct ksmbd_user	*user;

	GRWLock			update_lock;
	GList			*tree_conns;
	int			ref_counter;
};

struct ksmbd_tree_conn;

int sm_reserve_session(unsigned long long id,
		       struct ksmbd_user *user,
		       struct ksmbd_session **session);
void sm_release_session(struct ksmbd_session *sess);
void sm_bind_tree_conn(struct ksmbd_session *sess,
		       struct ksmbd_tree_conn *tree_conn);
int sm_handle_tree_disconnect(unsigned long long sess_id,
			      unsigned long long tree_conn_id);
unsigned int sm_session_count(void);

void sm_destroy(void);
void sm_init(void);

#endif /* __MANAGEMENT_TCONNECTION_H__ */
