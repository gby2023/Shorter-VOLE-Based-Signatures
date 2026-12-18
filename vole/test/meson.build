catch2 = subproject('catch2', default_options : ['tests=false'])
catch2_with_main_dep = catch2.get_variable('catch2_with_main_dep')
test_sources = [
  'test_pkp_owf.cpp',
  'test_pkp_optimal_encoding.cpp',
  'test_pkp_sign.cpp',
]
test_deps = [catch2_with_main_dep, sdsign_dep]
if get_option('enable_ring_signature')
  test_sources += [
    'ring_signature/test_selector.cpp',
    'ring_signature/test_keys.cpp',
    'ring_signature/test_quicksilver_soundness.cpp',
    'ring_signature/test_sign.cpp',
  ]
  test_deps += [ring_sdsign_dep]
  executable('bench_ring_signature', 'ring_signature/bench_ring_signature.cpp',
    dependencies : [sdsign_dep, ring_sdsign_dep])
endif
tests_exe = executable('tests', test_sources, dependencies : test_deps)
test('signatures', tests_exe, timeout : 300)
foreach op : ['keygen', 'sign', 'verify']
  executable('bench_sdsign_' + op, 'bench_sdsign_' + op + '.cpp',
    dependencies : [catch2_with_main_dep, sdsign_dep])
endforeach
