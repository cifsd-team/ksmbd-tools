/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 *   Copyright (C) 2018 Samsung Electronics Co., Ltd.
 *
 *   linux-ksmbd-devel@lists.sourceforge.net
 */

#ifndef _LINUX_KSMBD_SERVER_H
#define _LINUX_KSMBD_SERVER_H

#include <linux/types.h>

#define KSMBD_GENL_NAME		"SMBD_GENL"
#define KSMBD_GENL_VERSION		0x01

/* Features advertised in ksmbd_startup_request.ipc_features. */
#define KSMBD_IPC_FEATURE_QUOTA		0x01
#define KSMBD_IPC_FEATURE_QUOTA_STATE	0x02
#define KSMBD_IPC_FEATURE_QUOTA_BATCH	0x04
#define KSMBD_QUOTA_MAX_PATH		4096
#define KSMBD_QUOTA_MAX_ENTRIES		128

/* FILE_FS_CONTROL_INFORMATION quota state flags. */
#define KSMBD_QUOTA_STATE_TRACK		0x00000001
#define KSMBD_QUOTA_STATE_ENFORCE	0x00000002
#define KSMBD_QUOTA_STATE_INCOMPLETE	0x00000100
#define KSMBD_QUOTA_STATE_REBUILDING	0x00000200
#define KSMBD_QUOTA_STATE_MASK		(KSMBD_QUOTA_STATE_TRACK | \
					 KSMBD_QUOTA_STATE_ENFORCE | \
					 KSMBD_QUOTA_STATE_INCOMPLETE | \
					 KSMBD_QUOTA_STATE_REBUILDING)

#define KSMBD_REQ_MAX_ACCOUNT_NAME_SZ	48
#define KSMBD_REQ_MAX_HASH_SZ		18
#define KSMBD_REQ_MAX_SHARE_NAME	64

struct ksmbd_heartbeat {
	__u32	handle;
};

/*
 * Global config flags.
 */
#define KSMBD_GLOBAL_FLAG_INVALID		(0)
#define KSMBD_GLOBAL_FLAG_SMB2_LEASES		(1 << 0)
#define KSMBD_GLOBAL_FLAG_SMB3_ENCRYPTION	(1 << 1)
#define KSMBD_GLOBAL_FLAG_SMB3_MULTICHANNEL	(1 << 2)
#define KSMBD_GLOBAL_FLAG_SMB3_ENCRYPTION_OFF	(1 << 3)
#define KSMBD_GLOBAL_FLAG_DURABLE_HANDLES	(1 << 4)

enum ksmbd_wq_mode {
	KSMBD_WQ_PERCPU = 0,
	KSMBD_WQ_UNBOUND = 1,
};

struct ksmbd_startup_request {
	__u32	flags;
	__s32	signing;
	__s8	min_prot[16];
	__s8	max_prot[16];
	__s8	netbios_name[16];
	__s8	work_group[64];
	__s8	server_string[64];
	__u16	tcp_port;
	__u16	ipc_timeout;
	__u32	deadtime;
	__u32	file_max;
	__u32	smb2_max_write;
	__u32	smb2_max_read;
	__u32	smb2_max_trans;
	__u32	share_fake_fscaps;
	__u32	sub_auth[3];
	__u32	smb2_max_credits;
	__u32	smbd_max_io_size;	/* smbd read write size */
	__u32	max_connections;	/* Number of maximum simultaneous connections */
	__s8	bind_interfaces_only;
	__u32   max_ip_connections;	/* Number of maximum connection per ip address */
	__s8	aapl_model[32];		/* AAPL model string for Finder icon, e.g. "Xserve" */
	__u32	max_sessions_per_connection; /* Maximum sessions per connection */
	__u8	ipc_features;		/* KSMBD_IPC_FEATURE_* */
	__s8	reserved[461];		/* Reserved room */
	__u8	request_wq_mode;	/* enum ksmbd_wq_mode */
	__u32	ifc_list_sz;
	__s8	____payload[];
} __attribute__((packed));

#define KSMBD_STARTUP_CONFIG_INTERFACES(s)	((s)->____payload)

struct ksmbd_shutdown_request {
	__s32	reserved[16];
};

struct ksmbd_login_request {
	__u32	handle;
	__s8	account[KSMBD_REQ_MAX_ACCOUNT_NAME_SZ];
	__u32   reserved[16];		/* Reserved room */
};

struct ksmbd_login_response {
	__u32	handle;
	__u32	gid;
	__u32	uid;
	__s8	account[KSMBD_REQ_MAX_ACCOUNT_NAME_SZ];
	__u16	status;
	__u16	hash_sz;
	__s8	hash[KSMBD_REQ_MAX_HASH_SZ];
	__u32	session_expiry_lo;	/* Kerberos ticket expiry, SPNEGO only */
	__u32	session_expiry_hi;
	__u32	reserved[14];			/* Reserved room */
};

/*
 * IPC user login response extension.
 */
struct ksmbd_login_response_ext {
	__u32	handle;
	__s32	ngroups;			/* supplementary group count */
	__s8   reserved[128];			/* Reserved room */
	__s8   ____payload[];
};

struct ksmbd_share_config_request {
	__u32	handle;
	__s8	share_name[KSMBD_REQ_MAX_SHARE_NAME];
	__u32   reserved[16];		/* Reserved room */
};

struct ksmbd_share_config_response {
	__u32	handle;
	__u32	flags;
	__u16	create_mask;
	__u16	directory_mask;
	__u16	force_create_mode;
	__u16	force_directory_mode;
	__u16	force_uid;
	__u16	force_gid;
	__s8	share_name[KSMBD_REQ_MAX_SHARE_NAME];
	__u32   reserved[111];		/* Reserved room */
	__u32   payload_sz;
	__u32	veto_list_sz;
	__s8	____payload[];
};

#define KSMBD_SHARE_CONFIG_VETO_LIST(s)	((s)->____payload)
#define KSMBD_SHARE_CONFIG_PATH(s)				\
	({							\
		char *p = (s)->____payload;			\
		if ((s)->veto_list_sz)				\
			p += (s)->veto_list_sz + 1;		\
		p;						\
	 })

struct ksmbd_tree_connect_request {
	__u32	handle;
	__u16	account_flags;
	__u16	flags;
	__u64	session_id;
	__u64	connect_id;
	__s8	account[KSMBD_REQ_MAX_ACCOUNT_NAME_SZ];
	__s8	share[KSMBD_REQ_MAX_SHARE_NAME];
	__s8	peer_addr[64];
	__u32   reserved[16];		/* Reserved room */
};

struct ksmbd_tree_connect_response {
	__u32	handle;
	__u16	status;
	__u16	connection_flags;
	__u32   reserved[16];		/* Reserved room */
};

struct ksmbd_tree_disconnect_request {
	__u64	session_id;
	__u64	connect_id;
	__u32   reserved[16];		/* Reserved room */
};

struct ksmbd_logout_request {
	__s8	account[KSMBD_REQ_MAX_ACCOUNT_NAME_SZ];
	__u32	account_flags;
	__u32   reserved[16];		/* Reserved room */
};

struct ksmbd_rpc_command {
	__u32	handle;
	__u32	flags;
	__u32	payload_sz;
	__u8	payload[];
};

struct ksmbd_spnego_authen_request {
	__u32	handle;
	__u16	spnego_blob_len;
	__u8	spnego_blob[];
};

struct ksmbd_spnego_authen_response {
	__u32	handle;
	struct ksmbd_login_response	login_response;
	__u16	session_key_len;
	__u16	spnego_blob_len;
	__u8	payload[];
};

enum ksmbd_quota_command {
	KSMBD_QUOTA_GET = 1,
	KSMBD_QUOTA_GET_NEXT,
	KSMBD_QUOTA_SET,
	KSMBD_QUOTA_PROBE,
	KSMBD_QUOTA_GET_STATE,
	KSMBD_QUOTA_GET_BATCH,
	KSMBD_QUOTA_GET_NEXT_BATCH,
	KSMBD_QUOTA_SET_BATCH,
};

/*
 * With KSMBD_IPC_FEATURE_QUOTA_BATCH, GET_BATCH and SET_BATCH append
 * count entries after path_len bytes rounded up to an 8-byte boundary.
 * GET_NEXT_BATCH sends only the path, with uid as the inclusive start
 * and count as the maximum number of entries to return.
 *
 * GET_BATCH returns one entry per UID in request order, with -ENOENT
 * for a missing quota. GET_NEXT_BATCH returns increasing UIDs and an
 * empty list at EOF. SET_BATCH and failed requests return only the
 * response header. Single-entry commands ignore count.
 */
struct ksmbd_quota_entry {
	__u32	uid;
	__s32	status;
	__u64	used;
	__s64	threshold;
	__s64	limit;
};

/*
 * Limits are bytes; -1 denotes an unlimited threshold or limit.
 * Senders zero unused reserved fields; receivers ignore them. Use those fields
 * for extensions without changing the structure sizes or the path offset.
 * Extensions that change behavior require capability negotiation.
 */
struct ksmbd_quota_request {
	__u32	handle;
	__u32	command;
	__u64	cookie;
	__u64	session_id;
	__u64	connect_id;
	__u64	ino;
	__s64	threshold;
	__s64	limit;
	__u32	uid;
	__u32	dev_major;
	__u32	dev_minor;
	__s32	fsid[2];
	__u32	count;
	__u32	reserved[15];
	__u32	path_len;
	__s8	path[];
};

struct ksmbd_quota_response {
	__u32	handle;
	__s32	status;
	__u64	cookie;
	__u64	used;
	__s64	threshold;
	__s64	limit;
	__u32	uid;
	__u32	flags;		/* KSMBD_QUOTA_STATE_* for GET_STATE */
	__u32	count;
	__u32	reserved[15];
	struct ksmbd_quota_entry entries[];
};

/*
 * This also used as NETLINK attribute type value.
 *
 * NOTE:
 * Response message type value should be equal to
 * request message type value + 1.
 */
enum ksmbd_event {
	KSMBD_EVENT_UNSPEC			= 0,
	KSMBD_EVENT_HEARTBEAT_REQUEST,

	KSMBD_EVENT_STARTING_UP,
	KSMBD_EVENT_SHUTTING_DOWN,

	KSMBD_EVENT_LOGIN_REQUEST,
	KSMBD_EVENT_LOGIN_RESPONSE		= 5,

	KSMBD_EVENT_SHARE_CONFIG_REQUEST,
	KSMBD_EVENT_SHARE_CONFIG_RESPONSE,

	KSMBD_EVENT_TREE_CONNECT_REQUEST,
	KSMBD_EVENT_TREE_CONNECT_RESPONSE,

	KSMBD_EVENT_TREE_DISCONNECT_REQUEST	= 10,

	KSMBD_EVENT_LOGOUT_REQUEST,

	KSMBD_EVENT_RPC_REQUEST,
	KSMBD_EVENT_RPC_RESPONSE,

	KSMBD_EVENT_SPNEGO_AUTHEN_REQUEST,
	KSMBD_EVENT_SPNEGO_AUTHEN_RESPONSE	= 15,

	KSMBD_EVENT_LOGIN_REQUEST_EXT,
	KSMBD_EVENT_LOGIN_RESPONSE_EXT,

	KSMBD_EVENT_QUOTA_REQUEST,
	KSMBD_EVENT_QUOTA_RESPONSE,

	KSMBD_EVENT_MAX
};

enum KSMBD_TREE_CONN_STATUS {
	KSMBD_TREE_CONN_STATUS_OK		= 0,
	KSMBD_TREE_CONN_STATUS_NOMEM,
	KSMBD_TREE_CONN_STATUS_NO_SHARE,
	KSMBD_TREE_CONN_STATUS_NO_USER,
	KSMBD_TREE_CONN_STATUS_INVALID_USER,
	KSMBD_TREE_CONN_STATUS_HOST_DENIED	= 5,
	KSMBD_TREE_CONN_STATUS_CONN_EXIST,
	KSMBD_TREE_CONN_STATUS_TOO_MANY_CONNS,
	KSMBD_TREE_CONN_STATUS_TOO_MANY_SESSIONS,
	KSMBD_TREE_CONN_STATUS_ERROR,
};

/*
 * User config flags.
 */
#define KSMBD_USER_FLAG_INVALID		(0)
#define KSMBD_USER_FLAG_OK		(1 << 0)
#define KSMBD_USER_FLAG_BAD_PASSWORD	(1 << 1)
#define KSMBD_USER_FLAG_BAD_UID		(1 << 2)
#define KSMBD_USER_FLAG_BAD_USER	(1 << 3)
#define KSMBD_USER_FLAG_GUEST_ACCOUNT	(1 << 4)
#define KSMBD_USER_FLAG_DELAY_SESSION	(1 << 5)
#define KSMBD_USER_FLAG_EXTENSION	(1 << 6)

/*
 * Share config flags.
 */
#define KSMBD_SHARE_FLAG_INVALID		(0)
#define KSMBD_SHARE_FLAG_AVAILABLE		(1 << 0)
#define KSMBD_SHARE_FLAG_BROWSEABLE		(1 << 1)
#define KSMBD_SHARE_FLAG_WRITEABLE		(1 << 2)
#define KSMBD_SHARE_FLAG_READONLY		(1 << 3)
#define KSMBD_SHARE_FLAG_GUEST_OK		(1 << 4)
#define KSMBD_SHARE_FLAG_GUEST_ONLY		(1 << 5)
#define KSMBD_SHARE_FLAG_STORE_DOS_ATTRS	(1 << 6)
#define KSMBD_SHARE_FLAG_OPLOCKS		(1 << 7)
#define KSMBD_SHARE_FLAG_PIPE			(1 << 8)
#define KSMBD_SHARE_FLAG_HIDE_DOT_FILES		(1 << 9)
#define KSMBD_SHARE_FLAG_INHERIT_OWNER		(1 << 10)
#define KSMBD_SHARE_FLAG_STREAMS		(1 << 11)
#define KSMBD_SHARE_FLAG_FOLLOW_SYMLINKS	(1 << 12)
#define KSMBD_SHARE_FLAG_ACL_XATTR		(1 << 13)
#define KSMBD_SHARE_FLAG_UPDATE			(1 << 14)
#define KSMBD_SHARE_FLAG_CROSSMNT		(1 << 15)
#define KSMBD_SHARE_FLAG_CONTINUOUS_AVAILABILITY	(1 << 16)
#define KSMBD_SHARE_FLAG_HIDE_UNREADABLE	(1 << 17)
#define KSMBD_SHARE_FLAG_TIME_MACHINE		(1 << 18)
#define KSMBD_SHARE_FLAG_WIDE_LINKS		(1 << 19)
#define KSMBD_SHARE_FLAG_ENCRYPT_DATA		(1 << 20)

/*
 * Tree connect request flags.
 */
#define KSMBD_TREE_CONN_FLAG_REQUEST_SMB1	(0)
#define KSMBD_TREE_CONN_FLAG_REQUEST_IPV6	(1 << 0)
#define KSMBD_TREE_CONN_FLAG_REQUEST_SMB2	(1 << 1)

/*
 * Tree connect flags.
 */
#define KSMBD_TREE_CONN_FLAG_GUEST_ACCOUNT	(1 << 0)
#define KSMBD_TREE_CONN_FLAG_READ_ONLY		(1 << 1)
#define KSMBD_TREE_CONN_FLAG_WRITABLE		(1 << 2)
#define KSMBD_TREE_CONN_FLAG_ADMIN_ACCOUNT	(1 << 3)
#define KSMBD_TREE_CONN_FLAG_UPDATE		(1 << 4)

/*
 * RPC over IPC.
 */
#define KSMBD_RPC_METHOD_RETURN		(1 << 0)
#define KSMBD_RPC_SRVSVC_METHOD_INVOKE	(1 << 1)
#define KSMBD_RPC_SRVSVC_METHOD_RETURN	((1 << 1) | KSMBD_RPC_METHOD_RETURN)
#define KSMBD_RPC_WKSSVC_METHOD_INVOKE	(1 << 2)
#define KSMBD_RPC_WKSSVC_METHOD_RETURN	((1 << 2) | KSMBD_RPC_METHOD_RETURN)
#define KSMBD_RPC_IOCTL_METHOD		((1 << 3) | KSMBD_RPC_METHOD_RETURN)
#define KSMBD_RPC_OPEN_METHOD		(1 << 4)
#define KSMBD_RPC_WRITE_METHOD		(1 << 5)
#define KSMBD_RPC_READ_METHOD		((1 << 6) | KSMBD_RPC_METHOD_RETURN)
#define KSMBD_RPC_CLOSE_METHOD		(1 << 7)
#define KSMBD_RPC_RAP_METHOD		((1 << 8) | KSMBD_RPC_METHOD_RETURN)
#define KSMBD_RPC_RESTRICTED_CONTEXT	(1 << 9)
#define KSMBD_RPC_SAMR_METHOD_INVOKE	(1 << 10)
#define KSMBD_RPC_SAMR_METHOD_RETURN	((1 << 10) | KSMBD_RPC_METHOD_RETURN)
#define KSMBD_RPC_LSARPC_METHOD_INVOKE	(1 << 11)
#define KSMBD_RPC_LSARPC_METHOD_RETURN	((1 << 11) | KSMBD_RPC_METHOD_RETURN)

#define KSMBD_RPC_OK			0
#define KSMBD_RPC_EBAD_FUNC		0x00000001
#define KSMBD_RPC_EACCESS_DENIED	0x00000005
#define KSMBD_RPC_EBAD_FID		0x00000006
#define KSMBD_RPC_ENOMEM		0x00000008
#define KSMBD_RPC_EBAD_DATA		0x0000000D
#define KSMBD_RPC_ENOTIMPLEMENTED	0x00000040
#define KSMBD_RPC_EINVALID_PARAMETER	0x00000057
#define KSMBD_RPC_EMORE_DATA		0x000000EA
#define KSMBD_RPC_EINVALID_LEVEL	0x0000007C
#define KSMBD_RPC_SOME_NOT_MAPPED	0x00000107
#define KSMBD_RPC_NONE_MAPPED		0x00000106

#define KSMBD_CONFIG_OPT_DISABLED	0
#define KSMBD_CONFIG_OPT_ENABLED	1
#define KSMBD_CONFIG_OPT_AUTO		2
#define KSMBD_CONFIG_OPT_MANDATORY	3

#endif /* _LINUX_KSMBD_SERVER_H */
