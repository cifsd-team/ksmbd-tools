// SPDX-License-Identifier: GPL-2.0-or-later
/*
 *   Copyright (C) 2018 Samsung Electronics Co., Ltd.
 *
 *   linux-cifsd-devel@lists.sourceforge.net
 */
#include <memory.h>
#include <glib.h>
#include <errno.h>
#include <linux/ksmbd_server.h>

#include <tools.h>
#include <worker.h>
#include <ipc.h>
#include <rpc.h>
#include <quota.h>

#include <management/user.h>
#include <management/share.h>
#include <management/tree_conn.h>
#include <management/spnego.h>

#define MAX_WORKER_THREADS	4
static GThreadPool *pool;
static GThreadPool *quota_pool;

#define VALID_IPC_MSG(m, t)					\
	({							\
		int ret = 1;					\
		if (((m)->sz != sizeof(t))) {			\
			pr_err("Bad message: %s\n", __func__);	\
			ret = 0;				\
		}						\
		ret;						\
	})

static int login_request(struct ksmbd_ipc_msg *msg)
{
	struct ksmbd_login_request *req;
	struct ksmbd_login_response *resp;
	struct ksmbd_ipc_msg *resp_msg;

	resp_msg = ipc_msg_alloc(sizeof(*resp));
	if (!resp_msg)
		goto out;

	req = (struct ksmbd_login_request *)msg->payload;
	resp = (struct ksmbd_login_response *)resp_msg->payload;

	resp->status = KSMBD_USER_FLAG_INVALID;
	if (VALID_IPC_MSG(msg, struct ksmbd_login_request))
		usm_handle_login_request(req, resp);

	resp_msg->type = KSMBD_EVENT_LOGIN_RESPONSE;
	resp->handle = req->handle;

	ipc_msg_send(resp_msg);
out:
	ipc_msg_free(resp_msg);
	return 0;
}

static int login_response_payload_sz(char *account)
{
	int payload_sz;
	struct ksmbd_user *user;

	if (account[0] == '\0')
		return 0;

	user = usm_lookup_user(account);
	if (!user)
		return 0;

	payload_sz = sizeof(gid_t) * user->ngroups;

	put_ksmbd_user(user);
	return payload_sz;
}

static int login_request_ext(struct ksmbd_ipc_msg *msg)
{
	struct ksmbd_login_request *req;
	struct ksmbd_login_response_ext *resp;
	struct ksmbd_ipc_msg *resp_msg;
	int payload_sz;

	req = (struct ksmbd_login_request *)msg->payload;

	payload_sz = login_response_payload_sz(req->account);
	resp_msg = ipc_msg_alloc(sizeof(*resp) + payload_sz);
	if (!resp_msg)
		goto out;

	resp = (struct ksmbd_login_response_ext *)resp_msg->payload;

	if (VALID_IPC_MSG(msg, struct ksmbd_login_request))
		usm_handle_login_request_ext(req, resp);

	resp_msg->type = KSMBD_EVENT_LOGIN_RESPONSE_EXT;
	resp->handle = req->handle;

	ipc_msg_send(resp_msg);
out:
	ipc_msg_free(resp_msg);
	return 0;
}

static int spnego_authen_request(struct ksmbd_ipc_msg *msg)
{
	struct ksmbd_spnego_authen_request *req;
	struct ksmbd_spnego_authen_response *resp;
	struct ksmbd_ipc_msg *resp_msg = NULL;
	struct ksmbd_ipc_msg *full_resp_msg;
	struct ksmbd_spnego_auth_out auth_out;
	struct ksmbd_login_request login_req;
	int retval = 0;

	req = (struct ksmbd_spnego_authen_request *)msg->payload;
	resp_msg = ipc_msg_alloc(sizeof(*resp));
	if (!resp_msg)
		return -ENOMEM;
	resp_msg->type = KSMBD_EVENT_SPNEGO_AUTHEN_RESPONSE;
	resp = (struct ksmbd_spnego_authen_response *)resp_msg->payload;
	resp->handle = req->handle;
	resp->login_response.status = KSMBD_USER_FLAG_INVALID;

	if (msg->sz <= sizeof(struct ksmbd_spnego_authen_request)) {
		retval = -EINVAL;
		goto out;
	}

	/* Authentication */
	if (spnego_handle_authen_request(req, &auth_out) != 0) {
		retval = -EPERM;
		goto out;
	}

	/* login */
	login_req.handle = req->handle;
	if (g_strlcpy((char *)login_req.account, auth_out.user_name,
			sizeof(login_req.account)) >=
	    sizeof(login_req.account)) {
		pr_err("Kerberos user name is too long\n");
		goto out_free_auth;
	}
	usm_handle_login_request(&login_req, &resp->login_response);
	if (!(resp->login_response.status & KSMBD_USER_FLAG_OK)) {
		pr_info("Unable to login user `%s'\n", login_req.account);
		goto out_free_auth;
	}

	/* Only successful logins need space for the key and SPNEGO blob. */
	full_resp_msg = ipc_msg_alloc(sizeof(*resp) +
			auth_out.key_len + auth_out.blob_len);
	if (!full_resp_msg) {
		resp->login_response.status = KSMBD_USER_FLAG_INVALID;
		retval = -ENOMEM;
		goto out_free_auth;
	}
	full_resp_msg->type = resp_msg->type;
	memcpy(full_resp_msg->payload, resp, sizeof(*resp));
	ipc_msg_free(resp_msg);
	resp_msg = full_resp_msg;
	resp = (struct ksmbd_spnego_authen_response *)resp_msg->payload;

	resp->session_key_len = auth_out.key_len;
	memcpy(resp->payload, auth_out.sess_key, auth_out.key_len);
	resp->spnego_blob_len = auth_out.blob_len;
	resp->login_response.session_expiry_lo = auth_out.session_expiry;
	resp->login_response.session_expiry_hi = auth_out.session_expiry >> 32;
	memcpy(resp->payload + auth_out.key_len, auth_out.spnego_blob,
			auth_out.blob_len);
out_free_auth:
	g_free(auth_out.spnego_blob);
	g_free(auth_out.sess_key);
	g_free(auth_out.user_name);
out:
	if (resp_msg) {
		ipc_msg_send(resp_msg);
		ipc_msg_free(resp_msg);
	}
	return retval;
}

static int tree_connect_request(struct ksmbd_ipc_msg *msg)
{
	struct ksmbd_tree_connect_request *req;
	struct ksmbd_tree_connect_response *resp;
	struct ksmbd_ipc_msg *resp_msg;

	resp_msg = ipc_msg_alloc(sizeof(*resp));
	if (!resp_msg)
		goto out;

	req = (struct ksmbd_tree_connect_request *)msg->payload;
	resp = (struct ksmbd_tree_connect_response *)resp_msg->payload;

	resp->status = KSMBD_TREE_CONN_STATUS_ERROR;
	resp->connection_flags = 0;

	if (VALID_IPC_MSG(msg, struct ksmbd_tree_connect_request))
		tcm_handle_tree_connect(req, resp);

	resp_msg->type = KSMBD_EVENT_TREE_CONNECT_RESPONSE;
	resp->handle = req->handle;

	ipc_msg_send(resp_msg);
out:
	ipc_msg_free(resp_msg);
	return 0;
}

static int share_config_request(struct ksmbd_ipc_msg *msg)
{
	struct ksmbd_share_config_request *req;
	struct ksmbd_share_config_response *resp;
	struct ksmbd_share *share = NULL;
	struct ksmbd_ipc_msg *resp_msg;
	int payload_sz = 0;

	req = (struct ksmbd_share_config_request *)msg->payload;
	if (VALID_IPC_MSG(msg, struct ksmbd_share_config_request)) {
		share = shm_lookup_share(req->share_name);
		if (share)
			payload_sz = shm_share_config_payload_size(share);
	}

	resp_msg = ipc_msg_alloc(sizeof(*resp) + payload_sz);
	if (!resp_msg)
		goto out;

	resp = (struct ksmbd_share_config_response *)resp_msg->payload;
	resp->payload_sz = payload_sz;
	shm_handle_share_config_request(share, resp);
	resp_msg->type = KSMBD_EVENT_SHARE_CONFIG_RESPONSE;
	resp->handle = req->handle;

	ipc_msg_send(resp_msg);
out:
	put_ksmbd_share(share);
	ipc_msg_free(resp_msg);
	return 0;
}

static int tree_disconnect_request(struct ksmbd_ipc_msg *msg)
{
	struct ksmbd_tree_disconnect_request *req;

	if (!VALID_IPC_MSG(msg, struct ksmbd_tree_disconnect_request))
		return -EINVAL;

	req = (struct ksmbd_tree_disconnect_request *)msg->payload;
	tcm_handle_tree_disconnect(req->session_id, req->connect_id);

	return 0;
}

static int logout_request(struct ksmbd_ipc_msg *msg)
{
	if (!VALID_IPC_MSG(msg, struct ksmbd_logout_request))
		return -EINVAL;

	return usm_handle_logout_request(msg->payload);
}

static int heartbeat_request(struct ksmbd_ipc_msg *msg)
{
	if (!VALID_IPC_MSG(msg, struct ksmbd_heartbeat))
		return -EINVAL;

	pr_debug("HEARTBEAT frame from the server\n");
	return 0;
}

static int rpc_request(struct ksmbd_ipc_msg *msg)
{
	struct ksmbd_rpc_command *req;
	struct ksmbd_rpc_command *resp;
	struct ksmbd_ipc_msg *resp_msg = NULL;
	int ret = -ENOTSUP;

	if (msg->sz < sizeof(struct ksmbd_rpc_command))
		goto out;

	req = (struct ksmbd_rpc_command *)msg->payload;
	if (req->payload_sz > msg->sz - sizeof(*req))
		goto out;
	if (req->flags & KSMBD_RPC_METHOD_RETURN)
		resp_msg = ipc_msg_alloc(KSMBD_IPC_MAX_MESSAGE_SIZE -
				sizeof(struct ksmbd_rpc_command));
	else
		resp_msg = ipc_msg_alloc(sizeof(struct ksmbd_rpc_command));
	if (!resp_msg)
		goto out;

	resp = (struct ksmbd_rpc_command *)resp_msg->payload;

	if ((req->flags & KSMBD_RPC_RAP_METHOD) == KSMBD_RPC_RAP_METHOD) {
		pr_err("RAP command is not supported yet %x\n", req->flags);
		ret = KSMBD_RPC_ENOTIMPLEMENTED;
	} else if (req->flags & KSMBD_RPC_OPEN_METHOD) {
		ret = rpc_open_request(req, resp);
	} else if (req->flags & KSMBD_RPC_CLOSE_METHOD) {
		ret = rpc_close_request(req, resp);
	} else if ((req->flags & KSMBD_RPC_IOCTL_METHOD) ==
		   KSMBD_RPC_IOCTL_METHOD) {
		ret = rpc_ioctl_request(req, resp, resp_msg->sz - sizeof(*resp));
	} else if (req->flags & KSMBD_RPC_WRITE_METHOD) {
		ret = rpc_write_request(req, resp);
	} else if ((req->flags & KSMBD_RPC_READ_METHOD) ==
		   KSMBD_RPC_READ_METHOD) {
		ret = rpc_read_request(req, resp, resp_msg->sz - sizeof(*resp));
	} else {
		pr_err("Unknown RPC method: %x\n", req->flags);
		ret = KSMBD_RPC_ENOTIMPLEMENTED;
	}

	resp_msg->type = KSMBD_EVENT_RPC_RESPONSE;
	resp->handle = req->handle;
	resp->flags = ret;
	resp_msg->sz = sizeof(struct ksmbd_rpc_command) + resp->payload_sz;

	ipc_msg_send(resp_msg);
out:
	ipc_msg_free(resp_msg);
	return 0;
}

static int quota_request(struct ksmbd_ipc_msg *msg)
{
	const struct ksmbd_quota_request *req = (const void *)msg->payload;
	struct ksmbd_ipc_msg *reply;

	reply = ipc_msg_alloc(quota_response_size(req, msg->sz));
	if (!reply)
		return -ENOMEM;
	reply->type = KSMBD_EVENT_QUOTA_RESPONSE;
	reply->sz = quota_handle_request(req, msg->sz, (void *)reply->payload,
					 reply->sz);
	ipc_msg_send(reply);
	ipc_msg_free(reply);
	return 0;
}

static void worker_pool_fn(gpointer event, gpointer user_data)
{
	struct ksmbd_ipc_msg *msg = event;

	switch (msg->type) {
	case KSMBD_EVENT_LOGIN_REQUEST:
		login_request(msg);
		break;

	case KSMBD_EVENT_TREE_CONNECT_REQUEST:
		tree_connect_request(msg);
		break;

	case KSMBD_EVENT_TREE_DISCONNECT_REQUEST:
		tree_disconnect_request(msg);
		break;

	case KSMBD_EVENT_LOGOUT_REQUEST:
		logout_request(msg);
		break;

	case KSMBD_EVENT_SHARE_CONFIG_REQUEST:
		share_config_request(msg);
		break;

	case KSMBD_EVENT_RPC_REQUEST:
		rpc_request(msg);
		break;

	case KSMBD_EVENT_HEARTBEAT_REQUEST:
		heartbeat_request(msg);
		break;

	case KSMBD_EVENT_SPNEGO_AUTHEN_REQUEST:
		spnego_authen_request(msg);
		break;

	case KSMBD_EVENT_QUOTA_REQUEST:
		quota_request(msg);
		break;

	case KSMBD_EVENT_LOGIN_REQUEST_EXT:
		login_request_ext(msg);
		break;

	default:
		pr_err("Unknown IPC message type: %d\n", msg->type);
		break;
	}

	ipc_msg_free(msg);
}

int wp_ipc_msg_push(struct ksmbd_ipc_msg *msg)
{
	/* Quota syscalls can wait for a transaction or a filesystem thaw. */
	if (msg->type == KSMBD_EVENT_QUOTA_REQUEST)
		return g_thread_pool_push(quota_pool, msg, NULL);
	return g_thread_pool_push(pool, msg, NULL);
}

void wp_destroy(void)
{
	if (quota_pool) {
		g_thread_pool_free(quota_pool, 1, 1);
		quota_pool = NULL;
	}
	if (pool) {
		g_thread_pool_free(pool, 1, 1);
		pool = NULL;
	}
}

void wp_init(void)
{
	if (!quota_pool)
		quota_pool = g_thread_pool_new(worker_pool_fn, NULL, 2, 0, NULL);
	if (!pool)
		pool = g_thread_pool_new(
			worker_pool_fn,
			NULL,
			MAX_WORKER_THREADS,
			0,
			NULL);
}
