quota_test = executable(
  'quota-test',
  'quota.c',
  '../mountd/quota.c',
  include_directories: include_dirs,
  dependencies: glib_dep,
  link_args: [
    '-Wl,--wrap=open,--wrap=open64,--wrap=close,--wrap=fstat,--wrap=fstat64,--wrap=__fxstat,--wrap=__fxstat64,--wrap=fstatfs,--wrap=fstatfs64,--wrap=syscall,--wrap=ioctl',
  ],
)
test('quota', quota_test, args: '--tap', protocol: 'tap')

session_test = executable(
  'session-test',
  'session.c',
  '../tools/management/session.c',
  '../tools/management/tree_conn.c',
  include_directories: include_dirs,
  dependencies: glib_dep,
)
test('session', session_test, args: '--tap', protocol: 'tap')

share_test = executable(
  'share-test',
  'share.c',
  '../tools/management/share.c',
  '../tools/management/user.c',
  '../tools/config_parser.c',
  include_directories: include_dirs,
  c_args: [
    '-DSYSCONFDIR="/nonexistent"',
    '-DRUNSTATEDIR="/nonexistent"',
  ],
  dependencies: glib_dep,
)
test('share', share_test, args: '--tap', protocol: 'tap')

ipc_test = executable(
  'ipc-test',
  'ipc.c',
  '../mountd/ipc.c',
  include_directories: include_dirs,
  dependencies: [
    glib_dep,
    libnl_dep,
    pthread_lib,
  ],
  link_args: '-Wl,--wrap=nl_socket_get_fd,--wrap=nl_recvmsgs_default',
)
test('ipc', ipc_test, args: '--tap', protocol: 'tap')

if krb5_dep.found()
  spnego_test = executable(
    'spnego-test',
    'spnego.c',
    '../tools/management/spnego.c',
    '../tools/asn1.c',
    include_directories: [include_dirs, include_directories('../tools/management')],
    dependencies: glib_dep,
  )
  test('spnego', spnego_test, args: '--tap', protocol: 'tap')
endif

rpc_test = executable(
  'rpc-test',
  'rpc.c',
  include_directories: include_dirs,
  dependencies: glib_dep,
  link_with: mountd_lib,
)
test('rpc', rpc_test, args: '--tap', protocol: 'tap')
