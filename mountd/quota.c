// SPDX-License-Identifier: GPL-2.0-or-later
#define _GNU_SOURCE
#include <endian.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/quota.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <unistd.h>
#include <linux/btrfs.h>
#include <linux/btrfs_tree.h>
#include <linux/dqblk_xfs.h>
#include <linux/magic.h>
#include <glib.h>

#include "quota.h"
#include "tools.h"
#include "management/share.h"
#include "management/session.h"

/* Allow building with headers predating quotactl_fd on these Linux ABIs. */
#ifndef SYS_quotactl_fd
#if (defined(__x86_64__) && !defined(__ILP32__)) || defined(__i386__) || \
    defined(__aarch64__) || defined(__arm__) || defined(__riscv)
#define SYS_quotactl_fd 443
#endif
#endif

struct quota_map {
	uint32_t uid;
	uint64_t qgroup;
};

static int quota_fd(int fd, unsigned int command, uint32_t uid, void *data)
{
#ifdef SYS_quotactl_fd
	if (syscall(SYS_quotactl_fd, fd, QCMD(command, USRQUOTA), uid, data))
		return -errno;
	return 0;
#else
	return -EOPNOTSUPP;
#endif
}

static int quota_bytes(uint64_t blocks, __s64 *bytes)
{
	if (blocks > INT64_MAX / QIF_DQBLKSIZE)
		return -EOVERFLOW;
	*bytes = blocks ? (__s64)(blocks * QIF_DQBLKSIZE) : -1;
	return 0;
}

static int quota_native_state(int fd, struct ksmbd_quota_response *resp)
{
	struct fs_quota_statv state = { .qs_version = FS_QSTATV_VERSION1 };
	int ret;

	ret = quota_fd(fd, Q_XGETQSTATV, 0, &state);
	if (ret == -ENOSYS) {
		struct if_dqinfo info;

		/* Q_XGETQSTATV also returns ENOSYS when all quotas are off. */
		ret = quota_fd(fd, Q_GETINFO, 0, &info);
		if (ret == -ESRCH)
			return 0;
		/* Q_GETINFO alone cannot tell whether limits are enforced. */
		return ret ? ret : -EOPNOTSUPP;
	}
	if (ret)
		return ret;
	if (state.qs_flags & FS_QUOTA_UDQ_ENFD)
		resp->flags = KSMBD_QUOTA_STATE_ENFORCE;
	else if (state.qs_flags & FS_QUOTA_UDQ_ACCT)
		resp->flags = KSMBD_QUOTA_STATE_TRACK;
	return 0;
}

static int quota_native_set(int fd, const struct ksmbd_quota_entry *entry)
{
	struct if_dqblk limits = { 0 };

	limits.dqb_bsoftlimit = entry->threshold == -1 ? 0 :
		((uint64_t)entry->threshold + QIF_DQBLKSIZE - 1) / QIF_DQBLKSIZE;
	limits.dqb_bhardlimit = entry->limit == -1 ? 0 :
		((uint64_t)entry->limit + QIF_DQBLKSIZE - 1) / QIF_DQBLKSIZE;
	limits.dqb_valid = QIF_BLIMITS;
	return quota_fd(fd, Q_SETQUOTA, entry->uid, &limits);
}

static int quota_native_get(int fd, uint32_t uid, bool exact,
			    struct ksmbd_quota_entry *entry)
{
	struct if_nextdqblk next = { 0 };
	int ret;

	/* GETNEXT avoids creating a record when an explicit SID has no quota. */
	ret = quota_fd(fd, Q_GETNEXTQUOTA, uid, &next);
	if (ret)
		return ret;
	if (next.dqb_id < uid || next.dqb_id == UINT32_MAX)
		return -EIO;
	if (exact && next.dqb_id != uid)
		return -ENOENT;
	if (next.dqb_curspace > INT64_MAX)
		return -EOVERFLOW;
	ret = quota_bytes(next.dqb_bsoftlimit, &entry->threshold);
	if (ret)
		return ret;
	ret = quota_bytes(next.dqb_bhardlimit, &entry->limit);
	if (ret)
		return ret;
	entry->uid = next.dqb_id;
	entry->used = next.dqb_curspace;
	return 0;
}

static int quota_map_cmp(const void *a, const void *b)
{
	const struct quota_map *ma = a, *mb = b;

	return (ma->uid > mb->uid) - (ma->uid < mb->uid);
}

static int quota_number(const char *str, char **end, uint64_t *value)
{
	if (!g_ascii_isdigit(*str))
		return -EINVAL;
	errno = 0;
	*value = g_ascii_strtoull(str, end, 10);
	return errno || *end == str ? -EINVAL : 0;
}

static int quota_parse_map(const char *text, GArray **result)
{
	g_auto(GStrv) tokens = NULL;
	GArray *maps;
	unsigned int i, j;
	int ret = -EINVAL;

	if (!text || !*text)
		return -EOPNOTSUPP;
	maps = g_array_new(FALSE, FALSE, sizeof(struct quota_map));
	tokens = g_strsplit_set(text, " ,\t", -1);
	for (i = 0; tokens[i]; i++) {
		struct quota_map map;
		uint64_t uid, level, id;
		char *end, *p = tokens[i];

		if (!*p)
			continue;
		if (quota_number(p, &end, &uid) || *end != ':' ||
		    uid >= UINT32_MAX)
			goto out;
		p = end + 1;
		if (quota_number(p, &end, &level) || *end != '/' ||
		    level > UINT16_MAX)
			goto out;
		p = end + 1;
		if (quota_number(p, &end, &id) || *end || !id ||
		    id >= (1ULL << 48))
			goto out;
		map.uid = uid;
		map.qgroup = (level << 48) | id;
		/* Two users must not change the same qgroup through this share. */
		for (j = 0; j < maps->len; j++) {
			struct quota_map *old = &g_array_index(maps, struct quota_map, j);

			if (old->uid == map.uid || old->qgroup == map.qgroup)
				goto out;
		}
		g_array_append_val(maps, map);
	}
	if (!maps->len)
		goto out;
	g_array_sort(maps, quota_map_cmp);
	*result = maps;
	return 0;
out:
	g_array_free(maps, TRUE);
	return ret;
}

static int quota_btrfs_item(int fd, unsigned int type, uint64_t qgroup,
			    void *item, size_t size)
{
	struct btrfs_ioctl_search_args args = { 0 };
	struct btrfs_ioctl_search_header hdr;

	args.key.tree_id = BTRFS_QUOTA_TREE_OBJECTID;
	args.key.min_objectid = 0;
	args.key.max_objectid = 0;
	args.key.min_type = type;
	args.key.max_type = type;
	args.key.min_offset = qgroup;
	args.key.max_offset = qgroup;
	args.key.max_transid = UINT64_MAX;
	args.key.nr_items = 1;
	if (ioctl(fd, BTRFS_IOC_TREE_SEARCH, &args))
		return -errno;
	if (!args.key.nr_items)
		return -ENOENT;
	memcpy(&hdr, args.buf, sizeof(hdr));
	if (args.key.nr_items != 1 || hdr.objectid || hdr.type != type ||
	    hdr.offset != qgroup || hdr.len < size ||
	    hdr.len > sizeof(args.buf) - sizeof(hdr))
		return -EIO;
	memcpy(item, args.buf + sizeof(hdr), size);
	return 0;
}

static int quota_btrfs_get(int fd, uint64_t qgroup,
			   struct ksmbd_quota_entry *entry)
{
	struct btrfs_qgroup_info_item info;
	struct btrfs_qgroup_limit_item limit;
	uint64_t flags, used, max;
	int ret;

	ret = quota_btrfs_item(fd, BTRFS_QGROUP_INFO_KEY, qgroup, &info, sizeof(info));
	if (ret)
		return ret;
	ret = quota_btrfs_item(fd, BTRFS_QGROUP_LIMIT_KEY, qgroup, &limit, sizeof(limit));
	if (ret)
		return ret;
	flags = le64toh(limit.flags);
	used = le64toh(info.rfer);
	max = le64toh(limit.max_rfer);
	if (used > INT64_MAX ||
	    ((flags & BTRFS_QGROUP_LIMIT_MAX_RFER) && max > INT64_MAX))
		return -EOVERFLOW;
	entry->used = used;
	entry->threshold = -1;
	entry->limit = flags & BTRFS_QGROUP_LIMIT_MAX_RFER ? (__s64)max : -1;
	return 0;
}

static int quota_btrfs_volume(int target_fd, struct ksmbd_share *share)
{
	struct btrfs_ioctl_fs_info_args root_info = { 0 }, target_info = { 0 };
	struct statfs fs;
	g_autofree char *path = NULL;
	int fd, ret = 0;

	if (!share->path)
		return -EINVAL;
	path = global_conf.root_dir ?
		g_strdup_printf("%s/%s", global_conf.root_dir, share->path) :
		g_strdup(share->path);
	fd = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (fd < 0)
		return errno == ENOENT || errno == ENOTDIR ? -ESTALE : -errno;
	if (fstatfs(fd, &fs))
		ret = -errno;
	else if (fs.f_type != BTRFS_SUPER_MAGIC)
		ret = -EOPNOTSUPP;
	else if (ioctl(fd, BTRFS_IOC_FS_INFO, &root_info) ||
		 ioctl(target_fd, BTRFS_IOC_FS_INFO, &target_info))
		ret = -errno;
	/* statfs fsid also includes the subvolume ID on Btrfs. */
	else if (memcmp(root_info.fsid, target_info.fsid, sizeof(root_info.fsid)))
		ret = -EOPNOTSUPP;
	close(fd);
	return ret;
}

static int quota_btrfs_prepare(int fd, struct ksmbd_share *share,
			       unsigned int command, GArray **maps,
			       struct ksmbd_quota_response *resp)
{
	struct btrfs_qgroup_status_item status;
	uint64_t flags;
	int ret;

	ret = quota_btrfs_volume(fd, share);
	if (ret)
		return ret;
	ret = quota_parse_map(share->btrfs_quota_map, maps);
	if (ret)
		return ret;
	ret = quota_btrfs_item(fd, BTRFS_QGROUP_STATUS_KEY, 0, &status, sizeof(status));
	if (ret && ret != -ENOENT)
		return ret;
	flags = ret == -ENOENT ? 0 : le64toh(status.flags);
	if (!(flags & BTRFS_QGROUP_STATUS_FLAG_ON))
		return command == KSMBD_QUOTA_GET_STATE ? 0 : -EOPNOTSUPP;
	if (command == KSMBD_QUOTA_GET_STATE) {
		resp->flags = KSMBD_QUOTA_STATE_ENFORCE;
		if (flags & BTRFS_QGROUP_STATUS_FLAG_INCONSISTENT)
			resp->flags |= KSMBD_QUOTA_STATE_INCOMPLETE;
		if (flags & BTRFS_QGROUP_STATUS_FLAG_RESCAN)
			resp->flags |= KSMBD_QUOTA_STATE_REBUILDING;
	}
	if ((command == KSMBD_QUOTA_GET || command == KSMBD_QUOTA_GET_NEXT) &&
	    (flags & (BTRFS_QGROUP_STATUS_FLAG_INCONSISTENT |
		      BTRFS_QGROUP_STATUS_FLAG_RESCAN)))
		return -EAGAIN;
	return 0;
}

/* The map is sorted by UID. Find the first candidate for GET or GET_NEXT. */
static unsigned int quota_map_start(const GArray *maps, uint32_t uid)
{
	unsigned int low = 0, high = maps->len;

	while (low < high) {
		unsigned int mid = low + (high - low) / 2;

		if (g_array_index(maps, struct quota_map, mid).uid < uid)
			low = mid + 1;
		else
			high = mid;
	}
	return low;
}

static int quota_btrfs_lookup(int fd, const GArray *maps, uint32_t uid, bool exact,
			       struct ksmbd_quota_entry *entry)
{
	unsigned int i;

	for (i = quota_map_start(maps, uid); i < maps->len; i++) {
		const struct quota_map *map = &g_array_index(maps, struct quota_map, i);
		int ret;

		if (exact && map->uid != uid)
			break;
		ret = quota_btrfs_get(fd, map->qgroup, entry);
		if (ret == -ENOENT && !exact)
			continue;
		if (!ret)
			entry->uid = map->uid;
		return ret;
	}
	return -ENOENT;
}

static int quota_set(int fd, const GArray *maps,
		     const struct ksmbd_quota_entry *entries, unsigned int count)
{
	uint64_t qgroups[KSMBD_QUOTA_MAX_ENTRIES];
	unsigned int i;
	int ret;

	/* Check every limit and mapping before changing the first one. */
	for (i = 0; i < count; i++) {
		const struct ksmbd_quota_entry *entry = &entries[i];

		if (maps) {
			unsigned int idx = quota_map_start(maps, entry->uid);
			const struct quota_map *map;

			if (idx == maps->len)
				return -ENOENT;
			map = &g_array_index(maps, struct quota_map, idx);
			if (map->uid != entry->uid)
				return -ENOENT;
			if (entry->threshold != -1)
				return -EOPNOTSUPP;
			qgroups[i] = map->qgroup;
		} else {
			/* A zero native limit disables enforcement. */
			if (!entry->threshold || !entry->limit)
				return -EOPNOTSUPP;
			if (entry->threshold > INT64_MAX - (QIF_DQBLKSIZE - 1) ||
			    entry->limit > INT64_MAX - (QIF_DQBLKSIZE - 1))
				return -EOVERFLOW;
		}
	}

	for (i = 0; i < count; i++) {
		if (maps) {
			struct btrfs_ioctl_qgroup_limit_args args = { 0 };

			args.qgroupid = qgroups[i];
			args.lim.flags = BTRFS_QGROUP_LIMIT_MAX_RFER;
			args.lim.max_rfer = entries[i].limit == -1 ?
				UINT64_MAX : (uint64_t)entries[i].limit;
			ret = ioctl(fd, BTRFS_IOC_QGROUP_LIMIT, &args) ? -errno : 0;
		} else {
			ret = quota_native_set(fd, &entries[i]);
		}
		if (ret)
			return ret;
	}
	return 0;
}

struct quota_operation {
	unsigned int command;
	unsigned int count;
	bool batch;
	struct ksmbd_quota_entry single;
	const struct ksmbd_quota_entry *entries;
};

/* Decode old and new commands once so both go through the same access checks. */
static int quota_decode(const struct ksmbd_quota_request *req, size_t size,
			struct quota_operation *op)
{
	size_t payload = size - sizeof(*req);
	unsigned int i;

	if (req->path_len < 2 || req->path_len > KSMBD_QUOTA_MAX_PATH ||
	    req->path_len > payload || req->path[0] != '/' ||
	    strnlen((const char *)req->path, req->path_len) != req->path_len - 1)
		return -EINVAL;

	op->single.uid = req->uid;
	op->single.threshold = req->threshold;
	op->single.limit = req->limit;
	op->entries = &op->single;
	switch (req->command) {
	case KSMBD_QUOTA_GET_BATCH:
	case KSMBD_QUOTA_SET_BATCH: {
		size_t offset = (req->path_len + 7) & ~7U;

		if (!req->count || req->count > KSMBD_QUOTA_MAX_ENTRIES ||
		    payload != offset + req->count * sizeof(*op->entries))
			return -EINVAL;
		op->entries = (const void *)(req->path + offset);
		op->command = req->command == KSMBD_QUOTA_GET_BATCH ?
			KSMBD_QUOTA_GET : KSMBD_QUOTA_SET;
		op->count = req->count;
		break;
	}
	case KSMBD_QUOTA_GET_NEXT_BATCH:
		if (payload != req->path_len || req->uid == UINT32_MAX ||
		    !req->count || req->count > KSMBD_QUOTA_MAX_ENTRIES)
			return -EINVAL;
		op->command = KSMBD_QUOTA_GET_NEXT;
		op->count = req->count;
		break;
	case KSMBD_QUOTA_GET:
	case KSMBD_QUOTA_GET_NEXT:
	case KSMBD_QUOTA_SET:
	case KSMBD_QUOTA_PROBE:
	case KSMBD_QUOTA_GET_STATE:
		if (payload != req->path_len || req->uid == UINT32_MAX)
			return -EINVAL;
		op->command = req->command;
		op->count = 1;
		break;
	default:
		return -EINVAL;
	}
	op->batch = op->command != req->command;
	if (op->command == KSMBD_QUOTA_GET_NEXT)
		return 0;
	for (i = 0; i < op->count; i++) {
		const struct ksmbd_quota_entry *entry = &op->entries[i];

		if (entry->uid == UINT32_MAX)
			return -EINVAL;
		if (op->command == KSMBD_QUOTA_SET &&
		    (entry->threshold < -1 || entry->limit < -1))
			return -EOPNOTSUPP;
	}
	return 0;
}

static int quota_check_access(const struct quota_operation *op, uid_t uid,
			      unsigned int flags)
{
	unsigned int i;

	if (op->command == KSMBD_QUOTA_PROBE || op->command == KSMBD_QUOTA_GET_STATE)
		return 0;
	if (flags & KSMBD_TREE_CONN_FLAG_GUEST_ACCOUNT)
		return -EACCES;
	if (op->command == KSMBD_QUOTA_SET && !(flags & KSMBD_TREE_CONN_FLAG_WRITABLE))
		return -EACCES;
	if (!uid)
		return 0;
	if (op->command != KSMBD_QUOTA_GET)
		return -EACCES;
	for (i = 0; i < op->count; i++) {
		if (op->entries[i].uid != uid)
			return -EACCES;
	}
	return 0;
}

static int quota_get(int fd, const GArray *maps, const struct quota_operation *op,
		     struct ksmbd_quota_response *resp)
{
	bool exact = op->command == KSMBD_QUOTA_GET;
	uint32_t uid = op->single.uid;
	unsigned int i;

	for (i = 0; i < op->count; i++) {
		struct ksmbd_quota_entry entry = { 0 };
		int ret;

		if (exact)
			uid = op->entries[i].uid;
		else if (uid == UINT32_MAX)
			break;
		if (maps)
			ret = quota_btrfs_lookup(fd, maps, uid, exact, &entry);
		else
			ret = quota_native_get(fd, uid, exact, &entry);
		if (ret == -ENOENT && op->batch) {
			if (!exact)
				break;
			entry.uid = uid;
			entry.status = -ENOENT;
		} else if (ret) {
			return ret;
		}
		if (!op->batch) {
			resp->uid = entry.uid;
			resp->used = entry.used;
			resp->threshold = entry.threshold;
			resp->limit = entry.limit;
			return 0;
		}
		resp->entries[i] = entry;
		uid = entry.uid + 1;
	}
	resp->count = i;
	return 0;
}

size_t quota_response_size(const struct ksmbd_quota_request *req, size_t size)
{
	size_t len = sizeof(struct ksmbd_quota_response);

	if (size >= sizeof(*req) && req->count <= KSMBD_QUOTA_MAX_ENTRIES &&
	    (req->command == KSMBD_QUOTA_GET_BATCH ||
	     req->command == KSMBD_QUOTA_GET_NEXT_BATCH))
		len += req->count * sizeof(struct ksmbd_quota_entry);
	return len;
}

size_t quota_handle_request(const struct ksmbd_quota_request *req, size_t size,
			    struct ksmbd_quota_response *resp, size_t capacity)
{
	struct ksmbd_share *share = NULL;
	struct quota_operation op = { 0 };
	g_autoptr(GArray) maps = NULL;
	struct stat st;
	struct statfs fs;
	uid_t uid;
	unsigned int flags;
	char fd_path[64];
	int path_fd = -1, fd = -1, ret = -EINVAL;

	if (capacity < sizeof(*resp))
		return 0;
	memset(resp, 0, sizeof(*resp));
	if (size >= sizeof(req->handle))
		resp->handle = req->handle;
	if (size < sizeof(*req))
		goto out;
	resp->cookie = req->cookie;
	resp->uid = req->uid;
	if (capacity < quota_response_size(req, size))
		goto out;
	ret = quota_decode(req, size, &op);
	if (ret)
		goto out;
	ret = sm_get_quota_context(req->session_id, req->connect_id,
				   &share, &uid, &flags);
	if (ret) {
		if (ret == -ENOENT)
			ret = -EACCES;
		goto out;
	}
	ret = quota_check_access(&op, uid, flags);
	if (ret)
		goto out;

	/* Pin the object without invoking a device's open method. */
	path_fd = open((const char *)req->path,
		       O_PATH | O_CLOEXEC | O_NOFOLLOW);
	if (path_fd < 0) {
		ret = errno == ENOENT || errno == ENOTDIR ? -ESTALE : -errno;
		goto out;
	}
	if (fstat(path_fd, &st) || fstatfs(path_fd, &fs)) {
		ret = -errno;
		goto out;
	}
	/* Refuse a renamed/replaced path or a different mount namespace. */
	if (st.st_ino != req->ino || major(st.st_dev) != req->dev_major ||
	    minor(st.st_dev) != req->dev_minor ||
	    fs.f_fsid.__val[0] != req->fsid[0] || fs.f_fsid.__val[1] != req->fsid[1]) {
		ret = -ESTALE;
		goto out;
	}
	if (!S_ISDIR(st.st_mode) && !S_ISREG(st.st_mode)) {
		ret = -EOPNOTSUPP;
		goto out;
	}
	/* Reopen the verified object, even if the original path was replaced. */
	snprintf(fd_path, sizeof(fd_path), "/proc/self/fd/%d", path_fd);
	fd = open(fd_path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
	if (fd < 0) {
		ret = -errno;
		goto out;
	}
	if (fs.f_type == BTRFS_SUPER_MAGIC) {
		ret = quota_btrfs_prepare(fd, share, op.command, &maps, resp);
		if (ret || op.command == KSMBD_QUOTA_PROBE ||
		    op.command == KSMBD_QUOTA_GET_STATE)
			goto out;
	} else if (op.command == KSMBD_QUOTA_PROBE) {
		struct if_dqinfo info;

		ret = quota_fd(fd, Q_GETINFO, 0, &info);
		goto out;
	} else if (op.command == KSMBD_QUOTA_GET_STATE) {
		ret = quota_native_state(fd, resp);
		goto out;
	}

	if (op.command == KSMBD_QUOTA_SET)
		ret = quota_set(fd, maps, op.entries, op.count);
	else
		ret = quota_get(fd, maps, &op, resp);
out:
	if (fd >= 0)
		close(fd);
	if (path_fd >= 0)
		close(path_fd);
	put_ksmbd_share(share);
	resp->status = ret;
	return sizeof(*resp) + resp->count * sizeof(*resp->entries);
}
