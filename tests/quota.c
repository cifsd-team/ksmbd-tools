// SPDX-License-Identifier: GPL-2.0-or-later
#define _GNU_SOURCE
#include <endian.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/quota.h>
#include <sys/syscall.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/sysmacros.h>
#include <linux/btrfs.h>
#include <linux/btrfs_tree.h>
#include <linux/dqblk_xfs.h>
#include <linux/magic.h>
#include <glib.h>
#include "quota.h"
#include "ipc.h"
#include "tools.h"
#include "management/share.h"
#include "management/session.h"

_Static_assert(sizeof(struct ksmbd_quota_request) == 144, "quota request ABI");
_Static_assert(offsetof(struct ksmbd_quota_request, path) == 144, "quota path ABI");
_Static_assert(sizeof(struct ksmbd_quota_response) == 112, "quota response ABI");
_Static_assert(sizeof(struct ksmbd_quota_entry) == 32, "quota entry ABI");
_Static_assert(offsetof(struct ksmbd_quota_request, count) == 76, "quota request count ABI");
_Static_assert(offsetof(struct ksmbd_quota_response, count) == 48, "quota result count ABI");
_Static_assert(offsetof(struct ksmbd_quota_response, entries) == 112, "quota results ABI");
_Static_assert(offsetof(struct ksmbd_quota_response, flags) == 44, "quota flags ABI");
_Static_assert(KSMBD_QUOTA_GET_STATE == 5, "quota state command ABI");
_Static_assert(KSMBD_IPC_FEATURE_QUOTA_STATE == 0x02, "quota state feature ABI");
_Static_assert(KSMBD_IPC_FEATURE_QUOTA_BATCH == 0x04, "quota batch feature ABI");
_Static_assert(KSMBD_EVENT_QUOTA_REQUEST == 18, "quota event ABI");
_Static_assert(KSMBD_EVENT_QUOTA_RESPONSE == 19, "quota response event ABI");
_Static_assert(sizeof(struct ksmbd_ipc_msg) + sizeof(struct ksmbd_quota_request) +
	       KSMBD_QUOTA_MAX_PATH + KSMBD_QUOTA_MAX_ENTRIES * sizeof(struct ksmbd_quota_entry)
	       <= KSMBD_IPC_MAX_MESSAGE_SIZE, "maximum quota batch fits IPC");

struct smbconf_global global_conf;
static struct ksmbd_share share;
static uid_t session_uid;
static unsigned int conn_flags;
static int session_error, calls, updates, stale, other_volume;
static int is_btrfs, short_item, missing, quota_error;
static int state_error, missing_status;
static uint16_t native_flags;
static int open_error, reopen_error, reopens, path_closes, data_closes;
static mode_t target_mode;
static bool stat_checked, statfs_checked;
static uint64_t status_flags, qgroup_limit, last_qgroup, limit_flags;
static struct if_nextdqblk native;
static struct if_dqblk native_update;
static uint32_t native_end, last_uid;

int sm_get_quota_context(unsigned long long session, unsigned long long tree,
			 struct ksmbd_share **result, uid_t *uid,
			 unsigned int *flags)
{
	g_assert_cmpuint(session, ==, 7);
	g_assert_cmpuint(tree, ==, 8);
	if (session_error)
		return session_error;
	*result = &share;
	*uid = session_uid;
	*flags = conn_flags;
	return 0;
}

void put_ksmbd_share(struct ksmbd_share *unused)
{
	(void)unused;
}

int __wrap_open(const char *path, int flags, ...)
{
	g_assert_true(flags & O_CLOEXEC);
	if (!strcmp(path, "/share"))
		return 112;
	if (!strcmp(path, "/proc/self/fd/113")) {
		g_assert_false(flags & O_PATH);
		g_assert_true(stat_checked && statfs_checked);
		g_assert_true(S_ISDIR(target_mode) || S_ISREG(target_mode));
		reopens++;
		if (reopen_error) {
			errno = reopen_error;
			return -1;
		}
		return 111;
	}
	g_assert_true(!strcmp(path, "/target") || !strcmp(path, "/dir"));
	g_assert_true(flags & O_NOFOLLOW);
	g_assert_true(flags & O_PATH);
	if (open_error) {
		errno = open_error;
		return -1;
	}
	return 113;
}

int __wrap_open64(const char *path, int flags, ...)
{
	return __wrap_open(path, flags);
}

int __wrap_close(int fd)
{
	g_assert_true(fd == 111 || fd == 112 || fd == 113);
	if (fd == 113)
		path_closes++;
	if (fd == 111)
		data_closes++;
	return 0;
}

int __wrap_fstat(int fd, struct stat *st)
{
	g_assert_cmpint(fd, ==, 113);
	stat_checked = true;
	memset(st, 0, sizeof(*st));
	st->st_ino = 99 + (stale == 1);
	st->st_dev = makedev(8, 1 + (stale == 2));
	st->st_mode = target_mode;
	return 0;
}

int __wrap_fstatfs(int fd, struct statfs *st)
{
	if (fd == 113)
		statfs_checked = true;
	memset(st, 0, sizeof(*st));
	st->f_type = is_btrfs ? BTRFS_SUPER_MAGIC : EXT4_SUPER_MAGIC;
	st->f_fsid.__val[0] = 123 + (stale == 3) + (fd == 112 && other_volume);
	st->f_fsid.__val[1] = 456;
	if (fd == 112 && is_btrfs)
		st->f_fsid.__val[1] ^= 256;
	return 0;
}

int __wrap_fstat64(int fd, struct stat64 *st)
{
	g_assert_cmpint(fd, ==, 113);
	stat_checked = true;
	memset(st, 0, sizeof(*st));
	st->st_ino = 99 + (stale == 1);
	st->st_dev = makedev(8, 1 + (stale == 2));
	st->st_mode = target_mode;
	return 0;
}

/* Older glibc headers inline fstat() to these entry points at -O2. */
int __wrap___fxstat(int version, int fd, struct stat *st)
{
	(void)version;
	return __wrap_fstat(fd, st);
}

int __wrap___fxstat64(int version, int fd, struct stat64 *st)
{
	(void)version;
	return __wrap_fstat64(fd, st);
}

int __wrap_fstatfs64(int fd, struct statfs64 *st)
{
	if (fd == 113)
		statfs_checked = true;
	memset(st, 0, sizeof(*st));
	st->f_type = is_btrfs ? BTRFS_SUPER_MAGIC : EXT4_SUPER_MAGIC;
	st->f_fsid.__val[0] = 123 + (stale == 3) + (fd == 112 && other_volume);
	st->f_fsid.__val[1] = 456;
	if (fd == 112 && is_btrfs)
		st->f_fsid.__val[1] ^= 256;
	return 0;
}

long __wrap_syscall(long number, ...)
{
	const unsigned int getinfo = QCMD((unsigned int)Q_GETINFO, USRQUOTA);
	va_list args;
	int fd;
	unsigned int op, uid;
	void *data;

#ifdef SYS_quotactl_fd
	g_assert_cmpint(number, ==, SYS_quotactl_fd);
#else
	g_assert_cmpint(number, ==, 443);
#endif
	calls++;
	va_start(args, number);
	fd = va_arg(args, int);
	op = va_arg(args, unsigned int);
	uid = va_arg(args, unsigned int);
	data = va_arg(args, void *);
	va_end(args);
	g_assert_cmpint(fd, ==, 111);
	if (op == QCMD(Q_XGETQSTATV, USRQUOTA)) {
		struct fs_quota_statv *state = data;

		g_assert_cmpuint(uid, ==, 0);
		g_assert_cmpint(state->qs_version, ==, FS_QSTATV_VERSION1);
		if (state_error) {
			errno = state_error;
			return -1;
		}
		state->qs_flags = native_flags;
		return 0;
	}
	if (native_end) {
		if (uid >= native_end) {
			errno = ENOENT;
			return -1;
		}
		native.dqb_id = uid;
		last_uid = uid;
	} else {
		g_assert_cmpuint(uid, ==, op == getinfo ? 0 : 1000);
	}
	if (quota_error) {
		errno = quota_error;
		return -1;
	}
	if (op == getinfo) {
		memset(data, 0, sizeof(struct if_dqinfo));
	} else if (op == (unsigned int)QCMD((unsigned int)Q_SETQUOTA, USRQUOTA)) {
		native_update = *(struct if_dqblk *)data;
		updates++;
	} else {
		g_assert_cmpuint(op, ==, (unsigned int)QCMD((unsigned int)Q_GETNEXTQUOTA, USRQUOTA));
		*(struct if_nextdqblk *)data = native;
	}
	return 0;
}

int __wrap_ioctl(int fd, unsigned long command, ...)
{
	va_list args;
	void *data;

	calls++;
	va_start(args, command);
	data = va_arg(args, void *);
	va_end(args);
	if (command == BTRFS_IOC_FS_INFO) {
		struct btrfs_ioctl_fs_info_args *info = data;

		g_assert_true(fd == 111 || fd == 112);
		memset(info, 0, sizeof(*info));
		info->fsid[0] = 42 + (fd == 112 && other_volume);
		return 0;
	}
	g_assert_cmpint(fd, ==, 111);
	if (command == BTRFS_IOC_QGROUP_LIMIT) {
		struct btrfs_ioctl_qgroup_limit_args *limit = data;

		g_assert_cmpuint(limit->lim.flags, ==, BTRFS_QGROUP_LIMIT_MAX_RFER);
		updates++;
		last_qgroup = limit->qgroupid;
		qgroup_limit = limit->lim.max_rfer;
		return 0;
	} else {
		struct btrfs_ioctl_search_args *search = data;
		struct btrfs_ioctl_search_header header = { 0 };
		struct btrfs_qgroup_status_item status = { 0 };
		struct btrfs_qgroup_info_item info = { 0 };
		struct btrfs_qgroup_limit_item limit = { 0 };
		void *item;

		g_assert_cmpuint(command, ==, BTRFS_IOC_TREE_SEARCH);
		g_assert_cmpuint(search->key.tree_id, ==, BTRFS_QUOTA_TREE_OBJECTID);
		g_assert_cmpuint(search->key.min_type, ==, search->key.max_type);
		g_assert_cmpuint(search->key.min_offset, ==, search->key.max_offset);
		g_assert_cmpuint(search->key.nr_items, ==, 1);
		search->key.nr_items = 1;
		header.type = search->key.min_type;
		header.offset = search->key.min_offset;
		if (header.type == BTRFS_QGROUP_STATUS_KEY) {
			if (missing_status) {
				search->key.nr_items = 0;
				return 0;
			}
			header.len = sizeof(status);
			status.flags = htole64(status_flags);
			item = &status;
		} else if (header.type == BTRFS_QGROUP_INFO_KEY) {
			if (missing && header.offset == 256) {
				search->key.nr_items = 0;
				return 0;
			}
			header.len = sizeof(info);
			info.rfer = htole64(12345);
			info.rfer_cmpr = htole64(10000);
			item = &info;
		} else {
			g_assert_cmpuint(header.type, ==, BTRFS_QGROUP_LIMIT_KEY);
			header.len = sizeof(limit);
			limit.flags = htole64(limit_flags);
			limit.max_rfer = htole64(qgroup_limit);
			item = &limit;
		}
		memcpy(search->buf + sizeof(header), item, header.len);
		if (short_item)
			header.len = 0;
		memcpy(search->buf, &header, sizeof(header));
		return 0;
	}
}

static struct ksmbd_quota_request *request(unsigned int command)
{
	struct ksmbd_quota_request *req;

	req = g_malloc0(sizeof(*req) + sizeof("/target"));
	req->handle = 42;
	req->cookie = 0x123456789abcdef0ULL;
	req->command = command;
	req->session_id = 7;
	req->connect_id = 8;
	req->ino = 99;
	req->uid = 1000;
	req->dev_major = 8;
	req->dev_minor = 1;
	req->fsid[0] = 123;
	req->fsid[1] = 456;
	req->path_len = sizeof("/target");
	memcpy(req->path, "/target", req->path_len);
	req->threshold = -1;
	req->limit = 1048576;
	return req;
}

static int run(struct ksmbd_quota_request *req, struct ksmbd_quota_response *resp)
{
	size_t size = sizeof(*req) + sizeof("/target");

	g_assert_cmpuint(quota_response_size(req, size), ==, sizeof(*resp));
	g_assert_cmpuint(quota_handle_request(req, size, resp, sizeof(*resp)), ==, sizeof(*resp));
	g_assert_cmpuint(resp->handle, ==, req->handle);
	g_assert_cmpuint(resp->cookie, ==, req->cookie);
	return resp->status;
}

static void reset(void)
{
	memset(&global_conf, 0, sizeof(global_conf));
	memset(&share, 0, sizeof(share));
	share.path = "/share";
	share.btrfs_quota_map = "1001:0/257, 1000:0/256";
	session_uid = 0;
	conn_flags = KSMBD_TREE_CONN_FLAG_WRITABLE;
	session_error = calls = updates = stale = other_volume = 0;
	is_btrfs = short_item = missing = quota_error = 0;
	state_error = missing_status = 0;
	native_flags = 0;
	open_error = 0;
	reopen_error = reopens = path_closes = data_closes = 0;
	target_mode = S_IFDIR | 0755;
	stat_checked = statfs_checked = false;
	status_flags = BTRFS_QGROUP_STATUS_FLAG_ON;
	qgroup_limit = 1000000;
	limit_flags = BTRFS_QGROUP_LIMIT_MAX_RFER;
	memset(&native, 0, sizeof(native));
	memset(&native_update, 0, sizeof(native_update));
	native.dqb_id = 1000;
	native_end = last_uid = 0;
	native.dqb_curspace = 2048;
	native.dqb_bsoftlimit = 3;
	native.dqb_bhardlimit = 4;
}

static void test_auth(void)
{
	struct ksmbd_quota_request *req = request(KSMBD_QUOTA_SET);
	struct ksmbd_quota_response resp;

	reset();
	session_uid = 1000;
	g_assert_cmpint(run(req, &resp), ==, -EACCES);
	req->command = KSMBD_QUOTA_GET_NEXT;
	g_assert_cmpint(run(req, &resp), ==, -EACCES);
	req->command = KSMBD_QUOTA_GET;
	session_uid = 1001;
	g_assert_cmpint(run(req, &resp), ==, -EACCES);
	session_uid = 1000;
	conn_flags |= KSMBD_TREE_CONN_FLAG_GUEST_ACCOUNT;
	g_assert_cmpint(run(req, &resp), ==, -EACCES);
	g_assert_cmpint(calls, ==, 0);
	conn_flags = 0;
	session_uid = 0;
	req->command = KSMBD_QUOTA_SET;
	g_assert_cmpint(run(req, &resp), ==, -EACCES);
	conn_flags = KSMBD_TREE_CONN_FLAG_WRITABLE;
	session_error = -ENOENT;
	g_assert_cmpint(run(req, &resp), ==, -EACCES);
	g_assert_cmpint(updates, ==, 0);
	g_free(req);
}

static void test_identity(void)
{
	struct ksmbd_quota_request *req = request(KSMBD_QUOTA_SET);
	struct ksmbd_quota_response resp;

	reset();
	for (stale = 1; stale <= 3; stale++)
		g_assert_cmpint(run(req, &resp), ==, -ESTALE);
	g_assert_cmpint(calls, ==, 0);
	g_assert_cmpint(reopens, ==, 0);
	stale = 0;
	open_error = ENOENT;
	g_assert_cmpint(run(req, &resp), ==, -ESTALE);
	open_error = ENOTDIR;
	g_assert_cmpint(run(req, &resp), ==, -ESTALE);
	open_error = EACCES;
	g_assert_cmpint(run(req, &resp), ==, -EACCES);
	open_error = 0;
	is_btrfs = other_volume = 1;
	g_assert_cmpint(run(req, &resp), ==, -EOPNOTSUPP);
	g_assert_cmpint(updates, ==, 0);
	g_free(req);
}

static void test_safe_reopen(void)
{
	struct ksmbd_quota_request *req = request(KSMBD_QUOTA_GET);
	struct ksmbd_quota_response resp;
	const mode_t rejected[] = { S_IFCHR, S_IFBLK, S_IFIFO, S_IFSOCK, S_IFLNK };
	unsigned int i;

	for (i = 0; i < G_N_ELEMENTS(rejected); i++) {
		reset();
		target_mode = rejected[i] | 0600;
		g_assert_cmpint(run(req, &resp), ==, -EOPNOTSUPP);
		g_assert_cmpint(reopens, ==, 0);
		g_assert_cmpint(calls, ==, 0);
		g_assert_cmpint(path_closes, ==, 1);
	}
	reset();
	reopen_error = EACCES;
	g_assert_cmpint(run(req, &resp), ==, -EACCES);
	g_assert_cmpint(calls, ==, 0);
	g_assert_cmpint(path_closes, ==, 1);
	g_assert_cmpint(data_closes, ==, 0);
	reset();
	target_mode = S_IFREG | 0600;
	g_assert_cmpint(run(req, &resp), ==, 0);
	g_assert_cmpint(reopens, ==, 1);
	g_assert_cmpint(path_closes, ==, 1);
	g_assert_cmpint(data_closes, ==, 1);
	g_free(req);
}

static void test_request(void)
{
	struct ksmbd_quota_request *req = request(KSMBD_QUOTA_SET);
	struct ksmbd_quota_response resp;

	reset();
	req->path_len = UINT32_MAX;
	g_assert_cmpint(run(req, &resp), ==, -EINVAL);
	req->path_len = sizeof("/target");
	req->path[3] = 0;
	g_assert_cmpint(run(req, &resp), ==, -EINVAL);
	req->path[3] = 'r';
	req->command = 99;
	g_assert_cmpint(run(req, &resp), ==, -EINVAL);
	req->command = KSMBD_QUOTA_SET;
	req->limit = -2;
	g_assert_cmpint(run(req, &resp), ==, -EOPNOTSUPP);
	g_assert_cmpint(calls, ==, 0);
	quota_handle_request(req, 4, &resp, sizeof(resp));
	g_assert_cmpint(resp.status, ==, -EINVAL);
	g_free(req);
}

static void test_reserved(void)
{
	struct ksmbd_quota_request *req = request(KSMBD_QUOTA_GET);
	struct ksmbd_quota_response resp;
	unsigned int i;

	reset();
	memset(req->reserved, 0xa5, sizeof(req->reserved));
	req->count = UINT32_MAX;
	memset(&resp, 0xa5, sizeof(resp));
	g_assert_cmpint(run(req, &resp), ==, 0);
	g_assert_cmpuint(resp.used, ==, 2048);
	g_assert_cmpint(resp.limit, ==, 4096);
	g_assert_cmpuint(resp.flags, ==, 0);
	g_assert_cmpuint(resp.count, ==, 0);
	for (i = 0; i < G_N_ELEMENTS(resp.reserved); i++)
		g_assert_cmpuint(resp.reserved[i], ==, 0);
	g_free(req);
}

static void test_native(void)
{
	struct ksmbd_quota_request *req = request(KSMBD_QUOTA_GET);
	struct ksmbd_quota_response resp;

	reset();
	session_uid = 1000;
	g_assert_cmpint(run(req, &resp), ==, 0);
	g_assert_cmpuint(resp.used, ==, 2048);
	g_assert_cmpint(resp.threshold, ==, 3072);
	g_assert_cmpint(resp.limit, ==, 4096);
	native.dqb_id = 1001;
	g_assert_cmpint(run(req, &resp), ==, -ENOENT);
	session_uid = 0;
	req->command = KSMBD_QUOTA_GET_NEXT;
	g_assert_cmpint(run(req, &resp), ==, 0);
	g_assert_cmpuint(resp.uid, ==, 1001);
	native.dqb_id = 1000;
	native.dqb_bhardlimit = UINT64_MAX;
	g_assert_cmpint(run(req, &resp), ==, -EOVERFLOW);
	req->command = KSMBD_QUOTA_SET;
	req->threshold = 1025;
	g_assert_cmpint(run(req, &resp), ==, 0);
	g_assert_cmpuint(native_update.dqb_bsoftlimit, ==, 2);
	g_assert_cmpuint(native_update.dqb_bhardlimit, ==, 1024);
	g_assert_cmpuint(native_update.dqb_valid, ==, QIF_BLIMITS);
	req->threshold = -1;
	req->limit = -1;
	g_assert_cmpint(run(req, &resp), ==, 0);
	g_assert_cmpuint(native_update.dqb_bhardlimit, ==, 0);
	req->limit = 0;
	g_assert_cmpint(run(req, &resp), ==, -EOPNOTSUPP);
	req->limit = INT64_MAX;
	g_assert_cmpint(run(req, &resp), ==, -EOVERFLOW);
	req->limit = 1024;
	quota_error = EROFS;
	g_assert_cmpint(run(req, &resp), ==, -EROFS);
	g_free(req);
}

static void test_btrfs(void)
{
	struct ksmbd_quota_request *req = request(KSMBD_QUOTA_GET_NEXT);
	struct ksmbd_quota_response resp;

	reset();
	is_btrfs = 1;
	g_assert_cmpint(run(req, &resp), ==, 0);
	g_assert_cmpuint(resp.uid, ==, 1000);
	g_assert_cmpuint(resp.used, ==, 12345);
	g_assert_cmpint(resp.threshold, ==, -1);
	g_assert_cmpint(resp.limit, ==, 1000000);
	missing = 1;
	g_assert_cmpint(run(req, &resp), ==, 0);
	g_assert_cmpuint(resp.uid, ==, 1001);
	req->command = KSMBD_QUOTA_GET;
	g_assert_cmpint(run(req, &resp), ==, -ENOENT);
	missing = 0;
	limit_flags = BTRFS_QGROUP_LIMIT_RFER_CMPR;
	g_assert_cmpint(run(req, &resp), ==, 0);
	g_assert_cmpuint(resp.used, ==, 12345);
	g_assert_cmpint(resp.limit, ==, -1);
	req->command = KSMBD_QUOTA_SET;
	req->uid = 2000;
	g_assert_cmpint(run(req, &resp), ==, -ENOENT);
	req->uid = 1000;
	req->limit = 0;
	g_assert_cmpint(run(req, &resp), ==, 0);
	g_assert_cmpuint(last_qgroup, ==, 256);
	g_assert_cmpuint(qgroup_limit, ==, 0);
	req->limit = -1;
	g_assert_cmpint(run(req, &resp), ==, 0);
	g_assert_cmpuint(qgroup_limit, ==, UINT64_MAX);
	req->threshold = 1;
	g_assert_cmpint(run(req, &resp), ==, -EOPNOTSUPP);
	g_assert_cmpint(updates, ==, 2);
	g_free(req);
}

static void test_btrfs_errors(void)
{
	struct ksmbd_quota_request *req = request(KSMBD_QUOTA_GET);
	struct ksmbd_quota_response resp;
	const char *bad_maps[] = {"1000:0/256 1000:0/257", "1000:0/256 1001:0/256",
		"-1:0/256", "1000:65536/256", "1000:0/281474976710656", "1000:0/256x"};
	unsigned int i;

	reset();
	is_btrfs = 1;
	for (i = 0; i < G_N_ELEMENTS(bad_maps); i++) {
		share.btrfs_quota_map = (char *)bad_maps[i];
		g_assert_cmpint(run(req, &resp), ==, -EINVAL);
	}
	share.btrfs_quota_map = "";
	g_assert_cmpint(run(req, &resp), ==, -EOPNOTSUPP);
	share.btrfs_quota_map = "1000:0/256";
	short_item = 1;
	g_assert_cmpint(run(req, &resp), ==, -EIO);
	short_item = 0;
	status_flags = 0;
	g_assert_cmpint(run(req, &resp), ==, -EOPNOTSUPP);
	status_flags = BTRFS_QGROUP_STATUS_FLAG_ON | BTRFS_QGROUP_STATUS_FLAG_RESCAN;
	g_assert_cmpint(run(req, &resp), ==, -EAGAIN);
	g_assert_cmpint(updates, ==, 0);
	g_free(req);
}

static void test_native_state(void)
{
	struct ksmbd_quota_request *req = request(KSMBD_QUOTA_GET_STATE);
	struct ksmbd_quota_response resp;

	reset();
	session_uid = 1000;
	conn_flags = 0;
	req->uid = 0;
	native_flags = FS_QUOTA_GDQ_ACCT | FS_QUOTA_GDQ_ENFD;
	g_assert_cmpint(run(req, &resp), ==, 0);
	g_assert_cmpuint(resp.flags, ==, 0);
	native_flags |= FS_QUOTA_UDQ_ACCT;
	g_assert_cmpint(run(req, &resp), ==, 0);
	g_assert_cmpuint(resp.flags, ==, KSMBD_QUOTA_STATE_TRACK);
	native_flags |= FS_QUOTA_UDQ_ENFD;
	g_assert_cmpint(run(req, &resp), ==, 0);
	g_assert_cmpuint(resp.flags, ==, KSMBD_QUOTA_STATE_ENFORCE);
	g_assert_cmpuint(resp.uid, ==, req->uid);
	g_assert_cmpint(calls, ==, 3);

	state_error = EIO;
	g_assert_cmpint(run(req, &resp), ==, -EIO);
	g_assert_cmpuint(resp.flags, ==, 0);
	state_error = ENOSYS;
	quota_error = ENOSYS;
	g_assert_cmpint(run(req, &resp), ==, -ENOSYS);
	quota_error = ESRCH;
	g_assert_cmpint(run(req, &resp), ==, 0);
	g_assert_cmpuint(resp.flags, ==, 0);
	quota_error = EOPNOTSUPP;
	g_assert_cmpint(run(req, &resp), ==, -EOPNOTSUPP);
	quota_error = 0;
	g_assert_cmpint(run(req, &resp), ==, -EOPNOTSUPP);
	g_assert_cmpint(updates, ==, 0);
	g_free(req);
}

static void test_btrfs_state(void)
{
	struct ksmbd_quota_request *req = request(KSMBD_QUOTA_GET_STATE);
	struct ksmbd_quota_response resp;

	reset();
	is_btrfs = 1;
	req->uid = 0;
	g_assert_cmpint(run(req, &resp), ==, 0);
	g_assert_cmpuint(resp.flags, ==, KSMBD_QUOTA_STATE_ENFORCE);
	status_flags |= BTRFS_QGROUP_STATUS_FLAG_INCONSISTENT;
	g_assert_cmpint(run(req, &resp), ==, 0);
	g_assert_cmpuint(resp.flags, ==, KSMBD_QUOTA_STATE_ENFORCE |
					KSMBD_QUOTA_STATE_INCOMPLETE);
	status_flags |= BTRFS_QGROUP_STATUS_FLAG_RESCAN;
	g_assert_cmpint(run(req, &resp), ==, 0);
	g_assert_cmpuint(resp.flags, ==, KSMBD_QUOTA_STATE_ENFORCE |
					KSMBD_QUOTA_STATE_INCOMPLETE |
					KSMBD_QUOTA_STATE_REBUILDING);
	status_flags &= ~BTRFS_QGROUP_STATUS_FLAG_INCONSISTENT;
	g_assert_cmpint(run(req, &resp), ==, 0);
	g_assert_cmpuint(resp.flags, ==, KSMBD_QUOTA_STATE_ENFORCE |
					KSMBD_QUOTA_STATE_REBUILDING);
	status_flags = 0;
	g_assert_cmpint(run(req, &resp), ==, 0);
	g_assert_cmpuint(resp.flags, ==, 0);
	missing_status = 1;
	g_assert_cmpint(run(req, &resp), ==, 0);
	g_assert_cmpuint(resp.flags, ==, 0);
	req->command = KSMBD_QUOTA_PROBE;
	g_assert_cmpint(run(req, &resp), ==, -EOPNOTSUPP);
	req->command = KSMBD_QUOTA_GET_STATE;
	missing_status = 0;
	other_volume = 1;
	g_assert_cmpint(run(req, &resp), ==, -EOPNOTSUPP);
	other_volume = 0;
	short_item = 1;
	g_assert_cmpint(run(req, &resp), ==, -EIO);
	share.btrfs_quota_map = NULL;
	g_assert_cmpint(run(req, &resp), ==, -EOPNOTSUPP);
	g_assert_cmpint(updates, ==, 0);
	g_free(req);
}

static void test_guest_state(void)
{
	struct ksmbd_quota_request *req = request(KSMBD_QUOTA_GET_STATE);
	struct ksmbd_quota_response resp;

	reset();
	session_uid = 1000;
	conn_flags = KSMBD_TREE_CONN_FLAG_GUEST_ACCOUNT;
	native_flags = FS_QUOTA_UDQ_ACCT | FS_QUOTA_UDQ_ENFD;
	g_assert_cmpint(run(req, &resp), ==, 0);
	g_assert_cmpuint(resp.flags, ==, KSMBD_QUOTA_STATE_ENFORCE);
	is_btrfs = 1;
	g_assert_cmpint(run(req, &resp), ==, 0);
	g_assert_cmpuint(resp.flags, ==, KSMBD_QUOTA_STATE_ENFORCE);
	req->command = KSMBD_QUOTA_GET;
	g_assert_cmpint(run(req, &resp), ==, -EACCES);
	req->command = KSMBD_QUOTA_GET_NEXT;
	g_assert_cmpint(run(req, &resp), ==, -EACCES);
	session_uid = 0;
	conn_flags |= KSMBD_TREE_CONN_FLAG_WRITABLE;
	req->command = KSMBD_QUOTA_SET;
	g_assert_cmpint(run(req, &resp), ==, -EACCES);
	g_assert_cmpint(updates, ==, 0);
	g_free(req);
}

static void test_probe(void)
{
	struct ksmbd_quota_request *req = request(KSMBD_QUOTA_PROBE);
	struct ksmbd_quota_response resp;

	reset();
	session_uid = 1001;
	conn_flags = KSMBD_TREE_CONN_FLAG_GUEST_ACCOUNT;
	g_assert_cmpint(run(req, &resp), ==, 0);
	quota_error = ESRCH;
	g_assert_cmpint(run(req, &resp), ==, -ESRCH);
	quota_error = 0;
	is_btrfs = 1;
	g_assert_cmpint(run(req, &resp), ==, 0);
	share.btrfs_quota_map = "";
	g_assert_cmpint(run(req, &resp), ==, -EOPNOTSUPP);
	g_assert_cmpint(updates, ==, 0);
	g_free(req);
}

/* Use a path that needs padding before the entry array. */
static struct ksmbd_quota_request *batch_request(unsigned int command, unsigned int count)
{
	struct ksmbd_quota_request *req = request(command);
	struct ksmbd_quota_entry *entries;
	unsigned int i;

	req->count = count;
	req->path_len = sizeof("/dir");
	memcpy(req->path, "/dir", req->path_len);
	if (command == KSMBD_QUOTA_GET_NEXT_BATCH)
		return req;
	req = g_realloc(req, sizeof(*req) + 8 + count * sizeof(*entries));
	entries = (void *)(req->path + 8);
	memset(req->path + req->path_len, 0, 8 - req->path_len);
	for (i = 0; i < count; i++) {
		entries[i] = (struct ksmbd_quota_entry){
			.uid = 1000 + i,
			.threshold = -1,
			.limit = 1024 * (i + 1),
		};
	}
	return req;
}

static struct ksmbd_quota_response *run_batch(struct ksmbd_quota_request *req, int status)
{
	size_t size = sizeof(*req) + req->path_len;
	struct ksmbd_quota_response *resp;
	size_t capacity, len;

	if (req->command != KSMBD_QUOTA_GET_NEXT_BATCH)
		size = sizeof(*req) + 8 + req->count * sizeof(struct ksmbd_quota_entry);
	capacity = quota_response_size(req, size);
	resp = g_malloc(capacity);
	len = quota_handle_request(req, size, resp, capacity);
	g_assert_cmpuint(resp->handle, ==, req->handle);
	g_assert_cmpuint(resp->cookie, ==, req->cookie);
	g_assert_cmpint(resp->status, ==, status);
	g_assert_cmpuint(len, <=, capacity);
	g_assert_cmpuint(len, ==, sizeof(*resp) + resp->count * sizeof(*resp->entries));
	if (status || req->command == KSMBD_QUOTA_SET_BATCH)
		g_assert_cmpuint(resp->count, ==, 0);
	return resp;
}

static void test_batch_access(void)
{
	g_autofree struct ksmbd_quota_request *req = batch_request(KSMBD_QUOTA_GET_BATCH, 3);
	struct ksmbd_quota_entry *entries = (void *)(req->path + 8);

	reset();
	session_uid = 1000;
	entries[2].uid = 1000;
	g_free(run_batch(req, -EACCES));
	entries[1].uid = 1000;
	conn_flags |= KSMBD_TREE_CONN_FLAG_GUEST_ACCOUNT;
	g_free(run_batch(req, -EACCES));
	conn_flags = KSMBD_TREE_CONN_FLAG_WRITABLE;
	req->command = KSMBD_QUOTA_SET_BATCH;
	g_free(run_batch(req, -EACCES));
	req->command = KSMBD_QUOTA_GET_NEXT_BATCH;
	g_free(run_batch(req, -EACCES));
	session_uid = 0;
	conn_flags = 0;
	req->command = KSMBD_QUOTA_SET_BATCH;
	g_free(run_batch(req, -EACCES));
	g_assert_cmpint(reopens, ==, 0);
	g_assert_cmpint(calls, ==, 0);
	session_uid = 1000;
	req->command = KSMBD_QUOTA_GET_BATCH;
	g_free(run_batch(req, 0));
	g_assert_cmpint(reopens, ==, 1);
	g_assert_cmpint(calls, ==, 3);
}

static void test_batch_size(void)
{
	g_autofree struct ksmbd_quota_request *req = batch_request(KSMBD_QUOTA_GET_BATCH, 2);
	size_t size = sizeof(*req) + 8 + 2 * sizeof(struct ksmbd_quota_entry);
	size_t capacity = quota_response_size(req, size);
	g_autofree struct ksmbd_quota_response *resp = g_malloc(capacity);

	reset();
	g_assert_cmpuint(quota_handle_request(req, size - 1, resp, capacity), ==, sizeof(*resp));
	g_assert_cmpint(resp->status, ==, -EINVAL);
	quota_handle_request(req, size, resp, capacity - 1);
	g_assert_cmpint(resp->status, ==, -EINVAL);
	req->count = 0;
	quota_handle_request(req, size, resp, capacity);
	g_assert_cmpint(resp->status, ==, -EINVAL);
	req->command = KSMBD_QUOTA_GET_NEXT_BATCH;
	req->count = KSMBD_QUOTA_MAX_ENTRIES + 1;
	g_free(run_batch(req, -EINVAL));
	g_assert_cmpint(reopens, ==, 0);
}

static void test_batch_native(void)
{
	g_autofree struct ksmbd_quota_request *req =
		batch_request(KSMBD_QUOTA_GET_BATCH, KSMBD_QUOTA_MAX_ENTRIES);
	struct ksmbd_quota_entry *entries = (void *)(req->path + 8);
	struct ksmbd_quota_response *resp;

	reset();
	native_end = 1000 + KSMBD_QUOTA_MAX_ENTRIES;
	entries[1].uid = native_end;
	resp = run_batch(req, 0);
	g_assert_cmpuint(resp->count, ==, KSMBD_QUOTA_MAX_ENTRIES);
	g_assert_cmpint(resp->entries[1].status, ==, -ENOENT);
	g_assert_cmpuint(resp->entries[1].uid, ==, native_end);
	g_assert_cmpuint(resp->entries[2].uid, ==, 1002);
	g_assert_cmpuint(resp->entries[2].used, ==, 2048);
	g_assert_cmpint(reopens, ==, 1);
	g_assert_cmpint(data_closes, ==, 1);
	g_free(resp);

	req->command = KSMBD_QUOTA_GET_NEXT_BATCH;
	resp = run_batch(req, 0);
	g_assert_cmpuint(resp->count, ==, KSMBD_QUOTA_MAX_ENTRIES);
	g_assert_cmpuint(resp->entries[resp->count - 1].uid, ==, native_end - 1);
	g_free(resp);
	req->uid = native_end;
	resp = run_batch(req, 0);
	g_assert_cmpuint(resp->count, ==, 0);
	g_free(resp);
	native_end = UINT32_MAX;
	req->uid = UINT32_MAX - 1;
	resp = run_batch(req, 0);
	g_assert_cmpuint(resp->count, ==, 1);
	g_assert_cmpuint(resp->entries[0].uid, ==, UINT32_MAX - 1);
	g_free(resp);
}

static void test_batch_set(void)
{
	g_autofree struct ksmbd_quota_request *req = batch_request(KSMBD_QUOTA_SET_BATCH, 2);
	struct ksmbd_quota_entry *entries = (void *)(req->path + 8);

	reset();
	native_end = 1002;
	entries[1].uid = UINT32_MAX;
	g_free(run_batch(req, -EINVAL));
	entries[1].uid = 1001;
	entries[1].limit = 0;
	g_free(run_batch(req, -EOPNOTSUPP));
	entries[1].limit = INT64_MAX;
	g_free(run_batch(req, -EOVERFLOW));
	g_assert_cmpint(updates, ==, 0);
	entries[1].limit = 2048;
	g_free(run_batch(req, 0));
	g_assert_cmpint(updates, ==, 2);
	g_assert_cmpuint(last_uid, ==, 1001);
	g_assert_cmpuint(native_update.dqb_bhardlimit, ==, 2);

	/* A backend error stops the batch without retrying earlier updates. */
	reset();
	native_end = 1001;
	g_free(run_batch(req, -ENOENT));
	g_assert_cmpint(updates, ==, 1);
	g_assert_cmpint(calls, ==, 2);

	reset();
	is_btrfs = 1;
	entries[1].uid = 1002;
	g_free(run_batch(req, -ENOENT));
	entries[1].uid = 1001;
	entries[1].threshold = 1;
	g_free(run_batch(req, -EOPNOTSUPP));
	g_assert_cmpint(updates, ==, 0);
	entries[1].threshold = -1;
	g_free(run_batch(req, 0));
	g_assert_cmpint(updates, ==, 2);
	g_assert_cmpuint(last_qgroup, ==, 257);
	g_assert_cmpuint(qgroup_limit, ==, 2048);
}

static void test_batch_btrfs(void)
{
	g_autofree struct ksmbd_quota_request *req = batch_request(KSMBD_QUOTA_GET_BATCH, 3);
	struct ksmbd_quota_response *resp;

	reset();
	is_btrfs = 1;
	resp = run_batch(req, 0);
	g_assert_cmpuint(resp->count, ==, 3);
	g_assert_cmpuint(resp->entries[0].uid, ==, 1000);
	g_assert_cmpuint(resp->entries[1].uid, ==, 1001);
	g_assert_cmpint(resp->entries[2].status, ==, -ENOENT);
	g_assert_cmpint(reopens, ==, 1);
	/* Two volume checks, one status lookup and two reads per qgroup. */
	g_assert_cmpint(calls, ==, 7);
	g_free(resp);
	req->command = KSMBD_QUOTA_GET_NEXT_BATCH;
	missing = 1;
	resp = run_batch(req, 0);
	g_assert_cmpuint(resp->count, ==, 1);
	g_assert_cmpuint(resp->entries[0].uid, ==, 1001);
	g_free(resp);
	status_flags |= BTRFS_QGROUP_STATUS_FLAG_RESCAN;
	g_free(run_batch(req, -EAGAIN));
}

int main(int argc, char **argv)
{
	g_test_init(&argc, &argv, NULL);
	g_test_add_func("/quota/batch/access", test_batch_access);
	g_test_add_func("/quota/batch/size", test_batch_size);
	g_test_add_func("/quota/batch/native", test_batch_native);
	g_test_add_func("/quota/batch/set", test_batch_set);
	g_test_add_func("/quota/batch/btrfs", test_batch_btrfs);
	g_test_add_func("/quota/probe", test_probe);
	g_test_add_func("/quota/auth", test_auth);
	g_test_add_func("/quota/open-identity", test_identity);
	g_test_add_func("/quota/safe-reopen", test_safe_reopen);
	g_test_add_func("/quota/request-validation", test_request);
	g_test_add_func("/quota/reserved", test_reserved);
	g_test_add_func("/quota/native", test_native);
	g_test_add_func("/quota/native-state", test_native_state);
	g_test_add_func("/quota/btrfs", test_btrfs);
	g_test_add_func("/quota/btrfs-state", test_btrfs_state);
	g_test_add_func("/quota/guest-state", test_guest_state);
	g_test_add_func("/quota/btrfs-errors", test_btrfs_errors);
	return g_test_run();
}
