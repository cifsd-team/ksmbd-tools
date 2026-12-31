AM_CFLAGS = -I$(top_srcdir)/include $(GLIB_CFLAGS)
check_PROGRAMS = ipc-test quota-test rpc-test session-test share-test
if HAVE_LIBKRB5
check_PROGRAMS += spnego-test
endif
TESTS = $(check_PROGRAMS)
ipc_test_SOURCES = ipc.c ../mountd/ipc.c
ipc_test_CPPFLAGS = $(LIBNL_CFLAGS)
ipc_test_LDADD = $(GLIB_LIBS) $(LIBNL_LIBS) $(PTHREAD_LIBS)
ipc_test_LDFLAGS = -Wl,--wrap=nl_socket_get_fd,--wrap=nl_recvmsgs_default
quota_test_SOURCES = quota.c ../mountd/quota.c
quota_test_LDADD = $(GLIB_LIBS)
quota_test_LDFLAGS = -Wl,--wrap=open,--wrap=open64,--wrap=close,--wrap=fstat,--wrap=fstat64,--wrap=__fxstat,--wrap=__fxstat64,--wrap=fstatfs,--wrap=fstatfs64,--wrap=syscall,--wrap=ioctl
rpc_test_SOURCES = rpc.c
rpc_test_LDADD = $(top_builddir)/mountd/libmountd.a $(GLIB_LIBS)
session_test_SOURCES = session.c ../tools/management/session.c ../tools/management/tree_conn.c
session_test_LDADD = $(GLIB_LIBS)
share_test_SOURCES = share.c ../tools/management/share.c ../tools/management/user.c ../tools/config_parser.c
share_test_CPPFLAGS = -DSYSCONFDIR='"/nonexistent"' -DRUNSTATEDIR='"/nonexistent"'
share_test_LDADD = $(GLIB_LIBS)
spnego_test_SOURCES = spnego.c ../tools/management/spnego.c ../tools/asn1.c
spnego_test_CPPFLAGS = -I$(top_srcdir)/tools/management
spnego_test_LDADD = $(GLIB_LIBS)
EXTRA_DIST = meson.build
