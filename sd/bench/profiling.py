"""Identical outer phase timers; model and native kernel objects stay intact."""
from collections import deque
import hashlib
import json
from pathlib import Path
import re
import shlex
import subprocess
import sys


def run_build(command, log, cwd=None, env=None, show_output=False):
    command = [str(arg) for arg in command]
    log.write('$ ' + ' '.join(shlex.quote(arg) for arg in command) + '\n')
    log.flush()
    recent = deque(maxlen=20)
    with subprocess.Popen(command, cwd=cwd, env=env, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, universal_newlines=True, encoding='utf-8',
                          errors='replace', bufsize=1) as process:
        for line in process.stdout:
            log.write(line)
            log.flush()
            recent.append(line)
            if show_output:
                print(line, end='', file=sys.stderr, flush=True)
        status = process.wait()
    if status:
        if not show_output:
            for line in recent:
                print(line, end='', file=sys.stderr, flush=True)
        raise subprocess.CalledProcessError(status, command)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def instrument_original(original):
    text = '#include "new_modeling_profile.h"\n' + original
    start = text.index('EXPORT void sdith_sign(')
    middle = text.index('EXPORT uint64_t sdith_verify_tmp_bytes', start)
    end = text.index('EXPORT uint8_t sdith_verify(', middle)
    parts = [text[:start], text[start:middle], text[middle:end], text[end:]]
    for index, operation in [(1, 'SIGN'), (3, 'VERIFY')]:
        body = parts[index]
        at = body.index('{') + 1
        body = body[:at] + '\n  NEW_MODELING_PROFILE_BEGIN(NEW_MODELING_PROFILE_' + operation + ');' + body[at:]
        markers = [('// round 1 hash: prefix', 'NEW_MODELING_PHASE_COMMIT')]
        if operation == 'SIGN':
            markers += [('//  generate the batching challenge points', 'NEW_MODELING_PHASE_CORRELATION'),
                        ('// ----- open delta ------', 'NEW_MODELING_PHASE_RELATION')]
        else:
            markers += [('// ----- open delta ------', 'NEW_MODELING_PHASE_COMMIT'),
                        ('// From Vole perspective', 'NEW_MODELING_PHASE_OPEN'),
                        ('//  reconstruct the batching challenge points', 'NEW_MODELING_PHASE_CORRELATION'),
                        ('VERIFY_SUCCESS();', 'NEW_MODELING_PHASE_RELATION')]
        for needle, stage in markers:
            if body.count(needle) != 1:
                raise RuntimeError('unexpected upstream phase boundary: ' + needle)
            body = body.replace(needle, 'NEW_MODELING_PROFILE_MARK(' + stage + ');\n  ' + needle)
        if operation == 'SIGN':
            at = body.rfind('}')
            body = body[:at] + '  NEW_MODELING_PROFILE_MARK(NEW_MODELING_PHASE_OPEN);\n' + body[at:]
        needle = 'rsd_public_key_times_challenge_ref('
        if body.count(needle) != 1:
            raise RuntimeError('unexpected upstream matrix call')
        first = body.index(needle)
        last = body.index(';', first) + 1
        body = (body[:first] + 'NEW_MODELING_PROFILE_START(matrix_timer);\n  ' + body[first:last] +
                '\n  NEW_MODELING_PROFILE_END(matrix_timer, NEW_MODELING_DETAIL_MATRIX);' + body[last:])
        parts[index] = body
    text = ''.join(parts)
    stripped = re.sub(r'NEW_MODELING_PROFILE_(?:BEGIN|MARK|START|END)\([^;]*\);', '', text)
    stripped = stripped.replace('#include "new_modeling_profile.h"', '')
    if re.sub(r'\s+', '', stripped) != re.sub(r'\s+', '', original):
        raise RuntimeError('profiling changed the upstream algorithm')
    return text


def clock_with_outer_boundaries(original):
    """Use the driver's timestamps as the first and last phase boundaries."""
    text = original.replace('#include <chrono>', '#include <ctime>\n#include <cstdlib>')
    text, count = re.subn(r'EXPORT uint64_t new_modeling_profile_now\(void\) \{.*?\n\}',
        '''EXPORT uint64_t new_modeling_profile_now(void) {
  timespec t{};
  if (clock_gettime(CLOCK_MONOTONIC, &t)) std::abort();
  return uint64_t(t.tv_sec) * 1000000000ULL + uint64_t(t.tv_nsec);
}''', text, count=1, flags=re.S)
    if count != 1 or text.count('thread_local unsigned operation = 0;') != 1:
        raise RuntimeError('unexpected profiling clock layout')
    text = text.replace('thread_local unsigned operation = 0;',
                        'thread_local unsigned operation = 0;\nthread_local bool outer_interval = false;')
    old = '''EXPORT void new_modeling_profile_begin(unsigned op) {
  operation = op;
  cursor = new_modeling_profile_now();
}'''
    if text.count(old) != 1:
        raise RuntimeError('unexpected phase-start implementation')
    text = text.replace(old, '''EXPORT void bench_profile_begin(unsigned op, uint64_t start) {
  operation = op;
  cursor = start;
  outer_interval = true;
}
EXPORT void bench_profile_end(unsigned op, unsigned stage, uint64_t end) {
  if (!outer_interval || operation != op || end < cursor) std::abort();
  times[operation][stage] += end - cursor;
  cursor = end;
  outer_interval = false;
}
EXPORT void new_modeling_profile_begin(unsigned op) {
  operation = op;
  if (!outer_interval) cursor = new_modeling_profile_now();
}''')
    return text


def make_programs(root, cache, programs, build, labels=None, build_offset=0, build_total=None):
    """Replace only signature/clock objects in private archive copies."""
    names = list(programs)
    build_steps = 2 + len(names)
    build_total = build_total or build_offset + build_steps
    destination = cache / 'profiling'
    destination.mkdir(exist_ok=True)
    log_path = destination / 'build.log'

    def run(command, cwd=None):
        with log_path.open('a', encoding='utf-8') as log:
            try:
                run_build(command, log, cwd=cwd)
            except subprocess.CalledProcessError:
                raise RuntimeError('profiling build failed; see ' + str(log_path))

    marker = destination / 'build.json'
    if marker.exists():
        old = json.loads(marker.read_text(encoding='utf-8'))
        if old['production_key'] == build['key'] and all(
                Path(p).is_file() and sha(p) == h for p, h in old['program_hashes'].items()):
            print(f'Build [{build_offset + build_steps}/{build_total}]: profiling builds up to date.',
                  file=sys.stderr, flush=True)
            return dict(programs, **old['programs']), old
    print(f'Build [{build_offset + 1}/{build_total}]: profiling driver',
          file=sys.stderr, flush=True)
    model = root / 'sd-sdith-v3/src'
    driver = (root / 'bench/driver.cpp').read_text(encoding='utf-8')
    driver = driver.replace('#include "api.hpp"',
        '#include "api.hpp"\n#include "new_modeling_profile.h"\n#include <array>\n'
        'extern "C" void bench_profile_begin(unsigned, uint64_t);\n'
        'extern "C" void bench_profile_end(unsigned, unsigned, uint64_t);', 1)
    for name, hook in [
        ('t0', 'bench_profile_begin(NEW_MODELING_PROFILE_SIGN, t0);'),
        ('t1', 'bench_profile_end(NEW_MODELING_PROFILE_SIGN, NEW_MODELING_PHASE_OPEN, t1);'),
        ('t2', 'bench_profile_begin(NEW_MODELING_PROFILE_VERIFY, t2);'),
        ('t3', 'bench_profile_end(NEW_MODELING_PROFILE_VERIFY, NEW_MODELING_PHASE_RELATION, t3);')]:
        needle = 'const auto ' + name + ' = now_ns();'
        if driver.count(needle) != 2:
            raise RuntimeError('unexpected outer timing boundary: ' + name)
        driver = driver.replace(needle, needle + '\n      ' + hook)
    needle = 'std::vector<uint64_t> sign_ns(n), verify_ns(n);'
    assert driver.count(needle) == 1
    driver = driver.replace(needle, needle +
        '\n    std::vector<std::array<uint64_t,2*NEW_MODELING_PROFILE_STAGE_COUNT>> phase_ns(n);')
    needle = 'for (unsigned long long i=0; i<n; ++i) {\n      next_entropy(entropy);'
    assert driver.count(needle) == 1
    driver = driver.replace(needle, needle + '\n      new_modeling_profile_reset();')
    needle = 'if (!signed_ok || !verified) throw std::runtime_error("measured signature failed");'
    assert driver.count(needle) == 1
    driver = driver.replace(needle, 'new_modeling_profile_snapshot(phase_ns[i].data());\n      ' + needle)
    needle = '''    for (unsigned long long i=0;i<n;++i)
      std::printf("SAMPLE,%s,%s,%llu,%llu,%llu\\n",a->implementation,a->parameter,i+1,
        (unsigned long long)sign_ns[i],(unsigned long long)verify_ns[i]);'''
    assert driver.count(needle) == 1
    driver = driver.replace(needle,
        needle.replace('for (unsigned long long i=0;i<n;++i)',
                       'for (unsigned long long i=0;i<n;++i) {') + '''
      std::printf("PROFILE_SAMPLE,%s,%s,%llu",a->implementation,a->parameter,i+1);
      for(const auto ns:phase_ns[i])std::printf(",%llu",(unsigned long long)ns);
      std::printf("\\n");
    }''')
    driver_source = destination / 'driver.cpp'
    driver_source.write_text(driver, encoding='utf-8')
    driver_object = destination / 'driver.o'
    command = [build['compiler']['CXX'], '-O3', '-std=c++23', '-I' + str(root/'bench'),
               '-I' + str(model), '-c', str(driver_source), '-o', str(driver_object)]
    run(command)
    evidence = {'production_key': build['key'], 'driver_compile': command,
                'programs': {}, 'program_hashes': {}, 'archives': {},
                'scope': 'Outer phase and matrix timers only; model objects are not instrumented.'}

    def compile_copy(entry, source, output):
        arguments = shlex.split(entry['command'])
        original = Path(arguments[arguments.index('-c') + 1])
        arguments[arguments.index('-c') + 1] = str(source)
        arguments[arguments.index('-o') + 1] = str(output)
        arguments += ['-DNEW_MODELING_ENABLE_PROFILE', '-I' + str(original.parent), '-I' + str(model)]
        assert not any(a.startswith(('-flto', '-march=', '-mtune=')) for a in arguments)
        run(arguments)
        return arguments

    reference = cache / 'objects/sd-sdith-v3'
    entries = json.loads((reference/'compile_commands.json').read_text(encoding='utf-8'))
    entry = next(e for e in entries if e['file'].endswith('/src/new_modeling_profile.cpp'))
    clock_object = destination/'new_modeling_profile.cpp.o'
    clock_source = destination/'new_modeling_profile.cpp'
    print(f'Build [{build_offset + 2}/{build_total}]: profiling clock',
          file=sys.stderr, flush=True)
    clock_source.write_text(clock_with_outer_boundaries((model/'new_modeling_profile.cpp').read_text(encoding='utf-8')), encoding='utf-8')
    evidence['clock_compile'] = compile_copy(entry, clock_source, clock_object)
    evidence['same_outer_timestamps_for_total_and_phases'] = True
    for step, name in enumerate(names, build_offset + 3):
        print(f'Build [{step}/{build_total}]: profiling, ' + (labels or {}).get(name, name),
              file=sys.stderr, flush=True)
        folder = cache/'objects'/name
        dest = destination/name
        dest.mkdir(exist_ok=True)
        source = root/name/'src/sdith_signature.c'
        instrumented = dest/'sdith_signature.c'
        original = source.read_text(encoding='utf-8')
        instrumented.write_text(instrument_original(original) if name == 'sdith-v3' else original, encoding='utf-8')
        entries = json.loads((folder/'compile_commands.json').read_text(encoding='utf-8'))
        entry = next(e for e in entries if e['file'].endswith('/src/sdith_signature.c'))
        signature_object = dest/'sdith_signature.c.o'
        signature_compile = compile_copy(entry, instrumented, signature_object)
        library = folder/'libvole.a'
        private = dest/'libvole.a'
        private.write_bytes(library.read_bytes())
        members = subprocess.check_output(['ar','t',str(library)]).decode().splitlines()
        hashes = {m: hashlib.sha256(subprocess.check_output(['ar','p',str(library),m])).hexdigest()
                  for m in members}
        run(['ar','r',str(private),str(signature_object),str(clock_object)])
        for member, digest in hashes.items():
            if member not in ['sdith_signature.c.o', 'new_modeling_profile.cpp.o']:
                actual = hashlib.sha256(subprocess.check_output(['ar','p',str(private),member])).hexdigest()
                if actual != digest:
                    raise RuntimeError('profiling changed model/native object: ' + member)
        link = shlex.split((folder/'CMakeFiles/bench_unified.dir/link.txt').read_text(encoding='utf-8'))
        output = []; skip = False
        executable = dest/'bench_profile'
        for argument in link:
            if skip:
                skip = False
            elif argument == '-o':
                output += ['-o', str(executable)]; skip = True
            elif argument.endswith('/driver.o'):
                output.append(str(driver_object))
            elif argument == 'libvole.a':
                output.append(str(private))
            elif argument.endswith(('.o','.a')):
                output.append(argument if Path(argument).is_absolute() else str(folder/argument))
            else:
                output.append(argument)
        run(output, cwd=str(folder))
        evidence['programs'][name] = [str(executable)]
        evidence['program_hashes'][str(executable)] = sha(executable)
        evidence['archives'][name] = {'original_member_hashes': hashes,
            'verified_unchanged_members': [m for m in members if m not in ['sdith_signature.c.o','new_modeling_profile.cpp.o']],
            'signature_original_sha256': sha(source), 'signature_profile_sha256': sha(instrumented),
            'signature_compile': signature_compile, 'link': output,
            'only_signature_and_clock_objects_changed': True}
    marker.write_text(json.dumps(evidence, indent=2) + '\n', encoding='utf-8')
    return dict(programs, **evidence['programs']), evidence
