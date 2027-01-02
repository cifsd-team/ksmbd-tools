// SPDX-License-Identifier: GPL-2.0-or-later
#include "tools.h"

#include <string.h>
#include <unistd.h>
#include <glib.h>
#include <linux/ksmbd_server.h>
#include "config_parser.h"
#include "management/share.h"
#include "management/user.h"

int log_level = -1;
int ksmbd_health_status;
tool_main_fn *tool_main;

/* Messages logged while log_level is raised, for tests to check. */
static GString *log_output;

void __pr_log(int level, const char *fmt, ...)
{
	va_list args;

	va_start(args, fmt);
	if (log_output)
		g_string_append_vprintf(log_output, fmt, args);
	va_end(args);
}

const char *get_tool_name(void)
{
	return "share-test";
}

int addshare_main(int argc, char **argv)
{
	return 0;
}

int adduser_main(int argc, char **argv)
{
	return 0;
}

int mountd_main(int argc, char **argv)
{
	return 0;
}

int set_conf_contents(const char *conf, const char *contents)
{
	return -EINVAL;
}

unsigned char *base64_decode(char const *src, size_t *dstlen)
{
	return g_base64_decode(src, dstlen);
}

void gptrarray_printf(GPtrArray *gptrarray, const char *fmt, ...)
{
	va_list args;

	va_start(args, fmt);
	g_ptr_array_add(gptrarray, g_strdup_vprintf(fmt, args));
	va_end(args);
}

char **gptrarray_to_strv(GPtrArray *gptrarray)
{
	g_ptr_array_add(gptrarray, NULL);
	return (char **)g_ptr_array_free(gptrarray, 0);
}

static struct ksmbd_share *add_share(const char *k, const char *v)
{
	struct smbconf_group group = {
		.name = "share",
		.kv = g_hash_table_new_full(g_str_hash, g_str_equal,
					    g_free, g_free),
	};
	struct ksmbd_share *share;

	g_hash_table_insert(group.kv, g_strdup(k), g_strdup(v));
	g_assert_cmpint(shm_add_new_share(&group), ==, 0);
	g_hash_table_destroy(group.kv);

	share = shm_lookup_share("share");
	g_assert_nonnull(share);
	return share;
}

/* A share keeps the users on its lists alive after they are removed. */
static void test_remove_listed_user(gconstpointer data)
{
	enum share_users map = GPOINTER_TO_INT(data);
	struct ksmbd_share *share;
	struct ksmbd_user *user;

	usm_init();
	shm_init();
	g_assert_cmpint(usm_add_new_user(g_strdup("alice"), g_strdup("cGFzcw==")),
			==, 0);
	share = add_share(map == KSMBD_SHARE_READ_LIST_MAP ?
			  "read list" : "invalid users", "alice");

	user = usm_lookup_user("alice");
	g_assert_nonnull(user);
	g_assert_cmpint(user->ref_count, ==, 3);

	usm_remove_user(user);
	g_assert_null(usm_lookup_user("alice"));
	g_assert_cmpint(user->ref_count, ==, 2);
	/* Removing it again must not drop someone else's reference. */
	usm_remove_user(user);
	g_assert_cmpint(user->ref_count, ==, 2);
	put_ksmbd_user(user);

	g_assert_cmpint(shm_lookup_users_map(share, map, "alice"), ==, 0);
	put_ksmbd_share(share);
	shm_destroy();
	usm_destroy();
}

static void test_max_connections(void)
{
	struct ksmbd_share *share;
	int i;

	shm_init();
	share = add_share("max connections", "2");
	for (i = 0; i < 2; i++)
		g_assert_cmpint(shm_open_connection(share), ==, 0);

	/* A refused open still has to be closed. */
	g_assert_cmpint(shm_open_connection(share), !=, 0);
	shm_close_connection(share);

	shm_close_connection(share);
	g_assert_cmpint(shm_open_connection(share), ==, 0);
	put_ksmbd_share(share);
	shm_destroy();
}

static void check_path(char *root_dir, const char *path, const char *expected)
{
	struct ksmbd_share_config_response *resp;
	struct ksmbd_share *share;
	int payload_sz;

	shm_init();
	global_conf.root_dir = root_dir;
	share = add_share("path", path);
	payload_sz = shm_share_config_payload_size(share);
	g_assert_cmpint(payload_sz, >, strlen(expected));
	resp = g_malloc0(sizeof(*resp) + payload_sz);
	g_assert_cmpint(shm_handle_share_config_request(share, resp), ==, 0);
	g_assert_cmpstr((char *)KSMBD_SHARE_CONFIG_VETO_LIST(resp), ==,
			expected);
	g_free(resp);
	put_ksmbd_share(share);
	shm_destroy();
	global_conf.root_dir = NULL;
}

static void test_root_dir(void)
{
	check_path(NULL, "/srv", "/srv");
	check_path("/run/ksmbd", "/srv", "/run/ksmbd/srv");
	check_path("/run/ksmbd", "srv", "/run/ksmbd/srv");
	check_path("/run/ksmbd/", "srv", "/run/ksmbd/srv");
}

static char *parse_conf_check(const char *contents, void (*check)(int data),
			      int data)
{
	g_autofree char *path = NULL;
	int fd;

	fd = g_file_open_tmp("share-test-XXXXXX", &path, NULL);
	g_assert_cmpint(fd, >=, 0);
	close(fd);
	g_assert_true(g_file_set_contents(path, contents, -1, NULL));

	usm_init();
	shm_init();
	log_output = g_string_new(NULL);
	log_level = PR_INFO;
	g_assert_cmpint(cp_parse_smbconf(path), ==, 0);
	log_level = -1;
	if (check)
		check(data);
	shm_destroy();
	usm_destroy();
	unlink(path);

	g_clear_pointer(&global_conf.guest_account, g_free);
	g_clear_pointer(&global_conf.netbios_name, g_free);
	g_clear_pointer(&global_conf.server_string, g_free);
	g_clear_pointer(&global_conf.work_group, g_free);
	return g_string_free(g_steal_pointer(&log_output), FALSE);
}

static char *parse_conf(const char *contents)
{
	return parse_conf_check(contents, NULL, 0);
}

static void check_write_access(int writable)
{
	struct ksmbd_share *share = shm_lookup_share("s");

	g_assert_nonnull(share);
	g_assert_cmpint(!!test_share_flag(share, KSMBD_SHARE_FLAG_WRITEABLE),
			==, writable);
	g_assert_cmpint(!!test_share_flag(share, KSMBD_SHARE_FLAG_READONLY),
			==, !writable);
	put_ksmbd_share(share);
}

static void test_write_access(void)
{
	static const struct {
		const char *global, *share;
		int writable;
	} tests[] = {
		/* The share has precedence, whichever name is used. */
		{ "read only = no", "writable = no", 0 },
		{ "read only = no", "write ok = no", 0 },
		{ "read only = yes", "writeable = yes", 1 },
		{ "writable = yes", "write ok = no", 0 },
		{ "writable = yes", "read only = yes", 0 },
		/* Otherwise the defaults apply, with their own precedence. */
		{ "read only = no", "", 1 },
		{ "write ok = no\n\twritable = yes", "", 1 },
		{ "read only = yes\n\twritable = yes", "", 0 },
		{ "", "read only = no\n\twritable = no", 1 },
	};
	int i;

	for (i = 0; i < G_N_ELEMENTS(tests); i++) {
		g_autofree char *conf = g_strdup_printf(
			"[global]\n\t%s\n[s]\n\tpath = /srv\n\t%s\n",
			tests[i].global, tests[i].share);
		g_autofree char *log = NULL;

		g_test_message("`%s'", conf);
		log = parse_conf_check(conf, check_write_access,
				       tests[i].writable);
	}
}

static void test_ignored_parameters(void)
{
	g_autofree char *good = NULL, *unknown = NULL, *invalid = NULL;

	good = parse_conf("[global]\n\tworkgroup = X\n\tread only = no\n"
			  "[s]\n\tpath = /srv\n\tbrowseable = no\n");
	g_assert_cmpstr(good, ==, "");

	unknown = parse_conf("[global]\n\tlog file = /x\n"
			     "[s]\n\tpath = /srv\n\tbrowsable = no\n");
	g_assert_nonnull(strstr(unknown, "`log file = /x' in section `global'"));
	g_assert_nonnull(strstr(unknown, "`browsable = no' in section `s'"));
	g_assert_null(strstr(unknown, "path"));

	/* Only the actual error is reported for an invalid share. */
	invalid = parse_conf("[s]\n\tforce group = no:such\n\toplocks = no\n");
	g_assert_nonnull(strstr(invalid, "Invalid new share"));
	g_assert_null(strstr(invalid, "Ignored"));
}

static void test_trailing_blanks(void)
{
	g_auto(GStrv) options = g_strsplit("path = /srv/a b \t; comment|"
					   "comment = x \t|force user = ; x",
					   "|", -1);

	cp_smbconf_parser_init();
	cp_parse_external_smbconf_group("s", options);
	g_assert_cmpstr(g_hash_table_lookup(parser.current->kv, "path"), ==,
			"/srv/a b");
	g_assert_cmpstr(g_hash_table_lookup(parser.current->kv, "comment"), ==,
			"x");
	g_assert_null(g_hash_table_lookup(parser.current->kv, "force user"));
	cp_smbconf_parser_destroy();
}

static void test_option_names(void)
{
	g_auto(GStrv) good = g_strsplit("comment = x|path = /srv", "|", -1);
	g_auto(GStrv) bad = g_strsplit("comments = y|PATH \t= /new|pat = /z",
				       "|", -1);
	GHashTable *kv;

	cp_smbconf_parser_init();
	cp_parse_external_smbconf_group("s", good);
	cp_parse_external_smbconf_group("s", bad);
	kv = parser.current->kv;
	g_assert_cmpstr(g_hash_table_lookup(kv, "comment"), ==, "x");
	g_assert_cmpstr(g_hash_table_lookup(kv, "path"), ==, "/new");
	g_assert_cmpint(g_hash_table_size(kv), ==, 2);
	cp_smbconf_parser_destroy();
}

/* Only guest accounts from the user database are written back to it. */
static void test_guest_account(void)
{
	static char * const names[] = { "alice", "guest" };
	int i, j;

	usm_init();
	g_assert_cmpint(usm_add_new_user(g_strdup("alice"), g_strdup("cGFzcw==")),
			==, 0);
	for (i = 0; i < G_N_ELEMENTS(names); i++) {
		/* Several shares can have the same guest account. */
		for (j = 0; j < 2; j++) {
			struct ksmbd_user *user;

			g_assert_cmpint(usm_add_guest_account(names[i]), ==, 0);
			user = usm_lookup_user(names[i]);
			g_assert_nonnull(user);
			g_assert_true(test_user_flag(user,
					KSMBD_USER_FLAG_GUEST_ACCOUNT));
			g_assert_cmpint(user->is_implicit, ==, i);
			put_ksmbd_user(user);
		}
	}
	usm_destroy();
}

static void test_check_config(void)
{
	static const struct {
		const char *pwddb, *smbconf;
		int ret;
	} tests[] = {
		{ "alice:cGFzcw==\n", "[s]\n\tpath = /srv\n", 0 },
		{ "", "", 0 },
		{ NULL, "[s]\n", 0 },
		{ "alice\n", "[s]\n", -EINVAL },
		{ "", "[s]\n\toops\n", -EINVAL },
		{ "", NULL, -ENOENT },
	};
	g_autofree char *dir = g_dir_make_tmp("share-test-XXXXXX", NULL);
	g_autofree char *pwddb = g_build_filename(dir, "pwddb", NULL);
	g_autofree char *smbconf = g_build_filename(dir, "conf", NULL);
	int i;

	usm_init();
	for (i = 0; i < G_N_ELEMENTS(tests); i++) {
		if (tests[i].pwddb)
			g_assert_true(g_file_set_contents(pwddb, tests[i].pwddb,
							  -1, NULL));
		if (tests[i].smbconf)
			g_assert_true(g_file_set_contents(smbconf,
							  tests[i].smbconf,
							  -1, NULL));
		g_assert_cmpint(cp_check_config(pwddb, smbconf), ==,
				tests[i].ret);
		g_assert_null(parser.groups);
		g_assert_null(usm_lookup_user("alice"));
		unlink(pwddb);
		unlink(smbconf);
	}
	usm_destroy();
	rmdir(dir);
}

int main(int argc, char **argv)
{
	g_test_init(&argc, &argv, NULL);
	g_test_add_data_func("/share/remove-user/read-list",
			     GINT_TO_POINTER(KSMBD_SHARE_READ_LIST_MAP),
			     test_remove_listed_user);
	g_test_add_data_func("/share/remove-user/invalid-users",
			     GINT_TO_POINTER(KSMBD_SHARE_INVALID_USERS_MAP),
			     test_remove_listed_user);
	g_test_add_func("/share/max-connections", test_max_connections);
	g_test_add_func("/share/root-directory", test_root_dir);
	g_test_add_func("/share/ignored-parameters", test_ignored_parameters);
	g_test_add_func("/share/trailing-blanks", test_trailing_blanks);
	g_test_add_func("/share/option-names", test_option_names);
	g_test_add_func("/share/guest-account", test_guest_account);
	g_test_add_func("/share/write-access", test_write_access);
	g_test_add_func("/share/check-config", test_check_config);
	return g_test_run();
}
