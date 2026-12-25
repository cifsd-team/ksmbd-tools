// SPDX-License-Identifier: GPL-2.0-or-later
#include "tools.h"

#include <errno.h>
#include <string.h>
#include <glib.h>
#include <linux/ksmbd_server.h>
#include <management/spnego.h>
#include "spnego_mech.h"

#define NR_ROUNDS	1000

struct smbconf_global global_conf;
int log_level = -1;

static int authen_calls;
static int authen_result;
static unsigned int ap_req_len;
static char ap_req[8];

void __pr_log(int level, const char *fmt, ...)
{
}

const char *get_tool_name(void)
{
	return "spnego-test";
}

static int fake_handle_authen(struct spnego_mech_ctx *mech_ctx,
			      char *in_blob, unsigned int in_len,
			      struct ksmbd_spnego_auth_out *auth_out,
			      spnego_encode_t encode)
{
	static int in_use;

	/* Give another worker a chance to enter with the same context. */
	g_assert_true(g_atomic_int_compare_and_exchange(&in_use, 0, 1));
	g_thread_yield();
	authen_calls++;
	g_assert_cmpuint(in_len, <=, sizeof(ap_req));
	ap_req_len = in_len;
	memcpy(ap_req, in_blob, in_len);
	g_atomic_int_set(&in_use, 0);
	return authen_result;
}

struct spnego_mech_operations spnego_krb5_operations = {
	.handle_authen = fake_handle_authen,
};
struct spnego_mech_operations spnego_mskrb5_operations = {
	.handle_authen = fake_handle_authen,
};

#define SPNEGO_OID_TLV	0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02
#define KRB5_OID_TLV	0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, \
			0x01, 0x02, 0x02

static const unsigned char valid[] = {
	0x60, 0x30, SPNEGO_OID_TLV, 0xa0, 0x26, 0x30, 0x24,
	0xa0, 0x0d, 0x30, 0x0b, KRB5_OID_TLV,
	0xa2, 0x13, 0x04, 0x11, 0x60, 0x0f, KRB5_OID_TLV,
	0x01, 0x00, 0xaa, 0xbb,
};

/* The OID inside mechToken is empty. */
static const unsigned char empty_inner_oid[] = {
	0x60, 0x2c, SPNEGO_OID_TLV, 0xa0, 0x22, 0x30, 0x20,
	0xa0, 0x0d, 0x30, 0x0b, KRB5_OID_TLV,
	0xa2, 0x0f, 0x04, 0x0d, 0x60, 0x0b, 0x06, 0x00,
	0, 0, 0, 0, 0, 0, 0, 0, 0,
};

/* The mechTypes sequence uses a BER indefinite length. */
static const unsigned char indefinite_mech_types[] = {
	0x60, 0x2e, SPNEGO_OID_TLV, 0xa0, 0x24, 0x30, 0x22,
	0xa0, 0x0f, 0x30, 0x80, KRB5_OID_TLV, 0x00, 0x00,
	0xa2, 0x0f, 0x04, 0x0d, 0x60, 0x0b, 0x06, 0x00,
	0, 0, 0, 0, 0, 0, 0, 0, 0,
};

static int authen(const unsigned char *blob, size_t len)
{
	struct ksmbd_spnego_auth_out out = { 0 };
	g_autofree struct ksmbd_spnego_authen_request *req =
		g_malloc0(sizeof(*req) + len);

	req->spnego_blob_len = len;
	memcpy(req->spnego_blob, blob, len);
	return spnego_handle_authen_request(req, &out);
}

static void test_valid_token(void)
{
	authen_calls = 0;
	g_assert_cmpint(authen(valid, sizeof(valid)), ==, 0);
	g_assert_cmpint(authen_calls, ==, 1);
	g_assert_cmpmem(ap_req, ap_req_len, "\xaa\xbb", 2);
}

static gpointer authen_thread(gpointer data)
{
	int i;

	for (i = 0; i < NR_ROUNDS; i++)
		g_assert_cmpint(authen(valid, sizeof(valid)), ==, -EPERM);
	return NULL;
}

static void test_parallel_authen(void)
{
	GThread *threads[4];
	unsigned int i;

	authen_calls = 0;
	authen_result = -EINVAL;
	for (i = 0; i < G_N_ELEMENTS(threads); i++)
		threads[i] = g_thread_new("authen", authen_thread, NULL);
	for (i = 0; i < G_N_ELEMENTS(threads); i++)
		g_thread_join(threads[i]);
	authen_result = 0;
	g_assert_cmpuint(authen_calls, ==, G_N_ELEMENTS(threads) * NR_ROUNDS);
}

static void test_empty_inner_oid(void)
{
	authen_calls = 0;
	g_assert_cmpint(authen(empty_inner_oid, sizeof(empty_inner_oid)), ==,
			-EINVAL);
	g_assert_cmpint(authen_calls, ==, 0);
}

static void test_indefinite_length(void)
{
	authen_calls = 0;
	g_assert_cmpint(authen(indefinite_mech_types,
			       sizeof(indefinite_mech_types)), ==, -EINVAL);
	g_assert_cmpint(authen_calls, ==, 0);
}

static void test_truncated_token(void)
{
	size_t len;

	authen_calls = 0;
	for (len = 0; len < sizeof(valid); len++)
		g_assert_cmpint(authen(valid, len), ==, -EINVAL);
	g_assert_cmpint(authen_calls, ==, 0);
}

int main(int argc, char **argv)
{
	g_test_init(&argc, &argv, NULL);
	spnego_init();
	g_test_add_func("/spnego/valid-token", test_valid_token);
	g_test_add_func("/spnego/parallel-authen", test_parallel_authen);
	g_test_add_func("/spnego/empty-inner-oid", test_empty_inner_oid);
	g_test_add_func("/spnego/indefinite-length", test_indefinite_length);
	g_test_add_func("/spnego/truncated-token", test_truncated_token);
	return g_test_run();
}
