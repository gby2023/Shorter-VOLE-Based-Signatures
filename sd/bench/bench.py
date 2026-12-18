#!/usr/bin/env python3
"""Build and benchmark the native SD implementations."""
import argparse
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shlex
import shutil
import subprocess
import sys
sys.dont_write_bytecode = True
from profiling import make_programs, run_build
from table_format import markdown_table

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
CACHE = HERE / '.build'
COMMON = ['L1_short', 'L1_fast', 'L3_short', 'L3_fast', 'L5_short', 'L5_fast']
# SDitH v3 and the supplementary model both use the plain L3 names.
PAPER_ROWS = ['L1_short', 'L1_fast', 'L3_d3_short', 'L3_d3_fast', 'L5_short', 'L5_fast']
ALL_ROWS = COMMON[:4] + PAPER_ROWS[2:]
DIRECT_ORDER = ['sdith-v3', 'sd-sdith-v3', 'sd-sdith-v3-unoptimized']
DISPLAY_ORDER = ['sdith-v3', 'sd-sdith-v3-unoptimized', 'sd-sdith-v3']
DRIVER_FLAGS = ['-O3', '-std=c++23']
PROFILES = {name: {'lto': False, 'native_cpu': False} for name in DIRECT_ORDER}
STAGES = ['VOLE-generation', 'VOLE-check', 'H-expansion&folding',
          'Constraints&proof', 'Grinding&opening']
PERCENTAGES_NOTE = ('Percentages show the change relative to SDitH v3: + means larger or slower, '
                    'and − means smaller or faster.')
PROFILING_NOTE = ('Timings are split by protocol operation into five stages: VOLE generation, '
                  'consistency checking, H expansion and folding, constraint evaluation and proof '
                  'computation, and grinding and opening. The last stage of verification checks '
                  'the proof of work and opening. Our shorter witness speeds up VOLE generation '
                  'and checking relative to SDitH v3. Larger SD parameters slow H expansion and '
                  'folding. Section 4.6 reduces the Constraints&proof time. At L3 and L5, more '
                  'of the extra time relative to SDitH v3 comes from Constraints&proof.')
LABELS = {'L1_short': 'L1-short', 'L1_fast': 'L1-fast',
          'L3_short': 'L3 (11,4)-short', 'L3_fast': 'L3 (11,4)-fast',
          'L3_d3_short': 'L3 (12,3)-short', 'L3_d3_fast': 'L3 (12,3)-fast',
          'L5_short': 'L5-short', 'L5_fast': 'L5-fast'}
TITLES = {'sdith-v3': 'SDitH-v3',
          'sd-sdith-v3': 'Ours',
          'sd-sdith-v3-unoptimized': 'w/o §4.6'}
SD_PARAMETERS_NOTE = ('Both variants at each level use the same SD parameters. '
                      'η is the encoding length and d the degree bound.')


def has_supplementary_l3(rows):
    return any(r['implementation'] in DIRECT_ORDER[1:] and
               r['parameter'] in ('L3_short', 'L3_fast') for r in rows)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def save(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n', encoding='utf-8')


def sources():
    files = {}
    for folder in DIRECT_ORDER:
        for path in (ROOT / folder).rglob('*'):
            if path.is_file() and path.name != '.DS_Store' and '__pycache__' not in path.parts:
                files[str(path.relative_to(ROOT))] = sha(path)
    for name in ['bench.py', 'bench.sh', 'driver.cpp', 'api.hpp',
                 'sdith.cpp', 'check.cpp', 'sdith.cmake', 'profiling.py', 'table_format.py']:
        files['bench/' + name] = sha(HERE / name)
    return files


def check_compiler(cc, cxx):
    version = subprocess.check_output([cc, '-dumpfullversion']).decode().strip()
    if version != subprocess.check_output([cxx, '-dumpfullversion']).decode().strip():
        raise RuntimeError('CC and CXX must use the same GCC version')
    if 'gcc' not in subprocess.check_output([cc, '--version']).decode().lower():
        raise RuntimeError('GCC and G++ are required')
    if tuple(int(x) for x in version.split('.')) < (14, 2, 0):
        raise RuntimeError('GCC and G++ 14.2 or newer are required')
    return version


def build(jobs, order=DIRECT_ORDER, build_total=None):
    model_checks = set(DIRECT_ORDER[1:]).issubset(order)
    build_steps = 1 + len(order)
    build_total = build_total or build_steps
    cc = shutil.which(os.environ.get('CC', 'gcc'))
    cxx = shutil.which(os.environ.get('CXX', 'g++'))
    if not cc or not cxx or not shutil.which('cmake'):
        raise RuntimeError('GCC, G++ and CMake are required')
    version = check_compiler(cc, cxx)
    target = hashlib.sha256(subprocess.check_output(
        [cc, '-Q', '-march=native', '-mtune=native', '--help=target'])).hexdigest()
    cmake_version = subprocess.check_output(['cmake', '--version']).decode().splitlines()[0]
    source_files = sources()
    key = hashlib.sha256(json.dumps({'sources': source_files, 'driver_flags': DRIVER_FLAGS,
        'profiles': PROFILES, 'order': order,
        'cc': cc, 'cxx': cxx, 'version': version, 'target': target,
        'cmake': cmake_version}, sort_keys=True).encode()).hexdigest()
    CACHE.mkdir(exist_ok=True)
    marker = CACHE / 'build.json'
    if marker.exists():
        cached = json.loads(marker.read_text(encoding='utf-8'))
        if cached['key'] == key and all((CACHE / p).exists() and sha(CACHE / p) == h
                                       for p, h in cached['program_hashes'].items()) and all(
                Path(r['path']).exists() and sha(r['path']) == r['sha256']
                for r in cached['runtime'].values()):
            print(f'Build [{build_steps}/{build_total}]: native builds up to date.',
                  file=sys.stderr, flush=True)
            return {name: cached['programs'][name] for name in order}, cached
    for path in [CACHE / 'objects', CACHE / 'bin']:
        if path.exists():
            shutil.rmtree(str(path))
        path.mkdir(parents=True)
    log_path = CACHE / 'build.log'
    build_env = os.environ.copy()
    for name in ['CFLAGS', 'CXXFLAGS', 'CPPFLAGS', 'LDFLAGS']:
        build_env.pop(name, None)
    compile_commands = {}; actual_profiles = {}; programs = {}
    build_env.update(CC=cc, CXX=cxx)
    with log_path.open('w', encoding='utf-8') as log:
        def run(command):
            show_output = command[:2] == ['cmake', '--build']
            try:
                run_build(command, log, env=build_env, show_output=show_output)
            except subprocess.CalledProcessError:
                raise RuntimeError('build failed; see ' + str(log_path))
        obj = CACHE / 'objects/driver.o'
        print(f'Build [1/{build_total}]: benchmark driver', file=sys.stderr, flush=True)
        run([cxx] + DRIVER_FLAGS + ['-I' + str(HERE), '-c', HERE / 'driver.cpp', '-o', obj])
        for step, name in enumerate(order, 2):
            print(f'Build [{step}/{build_total}]: {TITLES[name]}',
                  file=sys.stderr, flush=True)
            dest = CACHE / 'objects' / name
            command = ['cmake', '-S', ROOT / name, '-B', dest,
                '-DCMAKE_BUILD_TYPE=Release', '-DCMAKE_C_COMPILER=' + cc,
                '-DCMAKE_CXX_COMPILER=' + cxx, '-DCMAKE_EXPORT_COMPILE_COMMANDS=ON',
                '-DCMAKE_INTERPROCEDURAL_OPTIMIZATION=OFF',
                '-DCMAKE_C_FLAGS=', '-DCMAKE_CXX_FLAGS=',
                '-DBUILD_TESTING=OFF', '-DBUILD_KATS=OFF', '-DBUILD_NEW_MODELING_CHECKS=OFF',
                '-DUSE_REFERENCE_CODE_ONLY=OFF', '-DBENCH_DRIVER_OBJECT=' + str(obj),
                '-DBENCH_HARNESS=' + str(HERE),
                '-DCMAKE_PROJECT_aq_vole_impl_INCLUDE=' + str(HERE / 'sdith.cmake')]
            if name in DIRECT_ORDER[1:]:
                command += ['-DNEW_MODELING_ENABLE_PROFILE=OFF', '-DBENCH_NEW_MODELING=ON',
                            '-DBENCH_BUILD_CHECKER=' + ('ON' if model_checks else 'OFF')]
            if name == 'sd-sdith-v3-unoptimized':
                command += ['-DBENCH_NEW_MODELING_UNOPTIMIZED=ON']
            print('Configuring ' + TITLES[name] + '...', file=sys.stderr, flush=True)
            run(command)
            print('Compiling ' + TITLES[name] + '...', file=sys.stderr, flush=True)
            run(['cmake', '--build', dest, '--target', 'bench_unified', '--parallel', str(jobs)])
            if model_checks and name in DIRECT_ORDER[1:]:
                run(['cmake', '--build', dest, '--target', 'bench_check', '--parallel', str(jobs)])
            commands = dest / 'compile_commands.json'
            for item in json.loads(commands.read_text(encoding='utf-8')):
                if Path(item['file']).suffix not in ['.c', '.cc', '.cpp', '.cxx']:
                    continue
                options = shlex.split(item['command'])
                lto = any(o.startswith('-flto') for o in options)
                native = '-march=native' in options and '-mtune=native' in options
                if '-O3' not in options or lto != PROFILES[name]['lto'] or \
                        native != PROFILES[name]['native_cpu'] or '-fno-lto' in options or \
                        '-DNDEBUG' not in options:
                    raise RuntimeError('upstream build profile mismatch: ' + item['file'])
                if any(o.startswith(('-march=', '-mtune=')) for o in options):
                    raise RuntimeError('unexpected CPU target override: ' + item['file'])
            link = shlex.split((dest / 'CMakeFiles/bench_unified.dir/link.txt').read_text(encoding='utf-8'))
            if any(o.startswith('-flto') for o in link) != PROFILES[name]['lto'] or '-fno-lto' in link:
                raise RuntimeError('upstream LTO link profile mismatch: ' + name)
            cmake_cache = {}
            for line in (dest / 'CMakeCache.txt').read_text(encoding='utf-8').splitlines():
                match = re.match(r'(CMAKE_(?:C|CXX)_FLAGS(?:_RELEASE)?):[^=]+=(.*)', line)
                if match:
                    cmake_cache[match.group(1)] = match.group(2)
            actual_profiles[name] = dict(PROFILES[name], cmake_flags=cmake_cache,
                                         link_command=link)
            compile_commands[name] = sha(commands)
            shutil.copy2(str(dest / 'bench_unified'), str(CACHE / 'bin' / name))
            programs[name] = [str(CACHE / 'bin' / name)]
            if model_checks and name in DIRECT_ORDER[1:]:
                shutil.copy2(str(dest / 'bench_check'), str(CACHE / 'bin' / (name + '-check')))
            print('Built ' + TITLES[name] + '.', file=sys.stderr, flush=True)
    binaries = [command[0] for command in programs.values()]
    program_hashes = {str(Path(p).relative_to(CACHE)): sha(p) for p in binaries}
    if model_checks:
        program_hashes.update({'bin/' + n + '-check': sha(CACHE / 'bin' / (n + '-check'))
                               for n in DIRECT_ORDER[1:]})
    runtime = {}
    for binary in binaries:
        listing = subprocess.check_output(['ldd', binary]).decode()
        for line in listing.splitlines():
            match = re.search(r'=> (/\S+)', line) or re.search(r'^\s*(/\S+)', line)
            if match:
                path = Path(match.group(1)); item = {'path': str(path), 'sha256': sha(path)}
                if path.name in runtime and runtime[path.name] != item:
                    raise RuntimeError('implementations use different runtimes')
                runtime[path.name] = item
    record = {'key': key, 'compiler': {'C': cc, 'CXX': cxx, 'version': version},
              'driver_flags': DRIVER_FLAGS, 'profiles': actual_profiles,
              'native_target_sha256': target,
              'cmake': cmake_version, 'compile_commands_sha256': compile_commands,
              'source_hashes': source_files, 'program_hashes': program_hashes,
              'driver_object_sha256': sha(CACHE / 'objects/driver.o'), 'runtime': runtime,
              'programs': programs}
    save(marker, record)
    return programs, record


def parse_output(raw, name, parameter, count, warmup_ms):
    samples = []; phases = []; meta = None; mean = None; warmup = None; valid_count = None
    for line in raw.splitlines():
        parts = line.split(',')
        if parts[0] == 'SAMPLE':
            if parts[1:3] != [name, parameter] or int(parts[3]) != len(samples) + 1:
                raise RuntimeError('sample identity/order mismatch')
            samples.append([int(parts[4]), int(parts[5])])
        elif parts[0] == 'PROFILE_SAMPLE':
            if parts[1:3] != [name, parameter] or int(parts[3]) != len(phases) + 1:
                raise RuntimeError('profile sample identity/order mismatch')
            phase = [int(v) for v in parts[4:]]
            if len(phase) != 20 or any(v < 0 for v in phase):
                raise RuntimeError('invalid profile sample')
            phases.append(phase)
        elif parts[0] == 'META':
            meta = parts
        elif parts[0] == 'MEAN':
            mean = parts
        elif parts[0] == 'WARMUP':
            if parts[1:3] != [name, parameter] or warmup is not None:
                raise RuntimeError('warmup identity mismatch')
            warmup = [int(x) for x in parts[3:]]
        elif parts[0] == 'CHECK' and parts[1].startswith('valid_signatures=') and \
                parts[2:] == ['changed_message=rejected', 'changed_signature=rejected']:
            valid_count = int(parts[1].split('=', 1)[1])
    if len(samples) != count or meta is None or mean is None or warmup is None or valid_count is None:
        raise RuntimeError('incomplete measurement or validation')
    if meta[1:3] != [name, parameter] or len(warmup) != 4 or warmup[0] < 1 or \
            warmup[3] != warmup_ms * 1000000 or min(warmup[1:3]) < warmup[3] or \
            valid_count != count + warmup[0]:
        raise RuntimeError('incomplete warmup or signature validation')
    if mean[1:3] != [name, parameter] or int(mean[3]) != count:
        raise RuntimeError('mean identity mismatch')
    values = [sum(s[i] for s in samples) / count / 1e6 for i in [0, 1]]
    if any(abs(values[i] - float(mean[i + 4])) > 1e-9 for i in [0, 1]):
        raise RuntimeError('arithmetic mean verification failed')
    profile = None; partitioned = []
    if phases:
        if len(phases) != count:
            raise RuntimeError('profile and total use different samples')
        for sample, phase in zip(samples, phases):
            operations = []
            for operation in range(2):
                p = phase[operation * 10:operation * 10 + 10]
                row = [p[0], p[1], p[4], p[2] - p[4], p[3]]
                if any(v < 0 for v in row) or sum(row) != sample[operation] or any(p[5:]):
                    raise RuntimeError('phase partition does not match the full API call')
                operations.append(row)
            partitioned.append(operations)
        profile = {operation: {stage: sum(p[index][j] for p in partitioned) / count / 1e6
                              for j, stage in enumerate(STAGES)}
                   for index, operation in enumerate(['sign', 'verify'])}
    return {'implementation': name, 'parameter': parameter, 'baseline_parameter': meta[3],
            'sign_ms': values[0], 'verify_ms': values[1], 'iterations': count,
            'warmup_calls': warmup[0], 'warmup_sign_ms': warmup[1] / 1e6,
            'warmup_verify_ms': warmup[2] / 1e6, 'valid_signature_count': valid_count,
            'public_key_bytes': int(meta[4]), 'secret_key_bytes': int(meta[5]),
            'signature_bytes': int(meta[6]), 'algorithm_parameters': ','.join(meta[7:]),
            'samples_ns': samples, 'profile_ms': profile, 'profile_samples_ns': partitioned,
            'native_output_sha256': hashlib.sha256(raw.encode()).hexdigest()}


def control_difference(row):
    """Compare identical input prefixes without changing any main samples."""
    count = len(row['control_samples_ns'])
    if not 1 <= count <= len(row['samples_ns']):
        raise RuntimeError('invalid control sample count')
    row['control_profiled_prefix_ms'] = {
        op: sum(s[i] for s in row['samples_ns'][:count]) / count / 1e6
        for i, op in enumerate(['sign', 'verify'])}
    row['control_difference_percent'] = {
        op: (row['control_profiled_prefix_ms'][op] / row['control_ms'][op] - 1) * 100
        for op in ['sign', 'verify']}
    row['control_within_one_percent'] = all(
        abs(v) <= 1 for v in row['control_difference_percent'].values())
    row['control_uses_same_input_prefix'] = True


def measure(iterations, warmup_ms, programs, profile_programs, control_iterations=100,
            model_rows=PAPER_ROWS):
    rows = []
    total = sum(len(COMMON if name == 'sdith-v3' else model_rows)
                for name in programs)
    current = 0
    for name in programs:
        for parameter in COMMON if name == 'sdith-v3' else model_rows:
            current += 1
            print(f'Benchmark [{current}/{total}]: ' + TITLES[name] + ': ' +
                  parameter.replace('_d3', ' (n=20160)').replace('_', '-'),
                  file=sys.stderr, flush=True)
            raw = subprocess.check_output(profile_programs[name] +
                [parameter, str(iterations), str(warmup_ms)]).decode()
            row = parse_output(raw, name, parameter, iterations, warmup_ms)
            if row['profile_ms'] is None:
                raise RuntimeError('missing phase measurements')
            control_count = min(control_iterations, iterations)
            raw = subprocess.check_output(programs[name] +
                [parameter, str(control_count), str(warmup_ms)]).decode()
            control = parse_output(raw, name, parameter, control_count, warmup_ms)
            for key in ['algorithm_parameters', 'signature_bytes', 'public_key_bytes',
                        'secret_key_bytes', 'baseline_parameter']:
                if row[key] != control[key]:
                    raise RuntimeError('paired profiling metadata mismatch: ' + key)
            row['overall_timing_source'] = 'same_calls_as_profiling'
            row['profile_total_samples_ns'] = row['samples_ns']
            row['profile_total_ms'] = {op: row[op + '_ms'] for op in ['sign', 'verify']}
            row['control_iterations'] = control_count
            row['control_samples_ns'] = control['samples_ns']
            row['control_ms'] = {op: control[op + '_ms'] for op in ['sign', 'verify']}
            control_difference(row)
            row['control_native_output_sha256'] = control['native_output_sha256']
            row['control_valid_signature_count'] = control['valid_signature_count']
            rows.append(row)
    return rows


def relative(value, baseline, original=False, digits=4):
    text = ('%.' + str(digits) + 'f') % value
    return text if original else text + ' (%+.2f%%)' % ((value / baseline - 1) * 100)


def size_relative(value, baseline, original=False):
    text = format(int(value), ',d')
    return text if original else text + ' (%+.2f%%)' % ((value / baseline - 1) * 100)


def compact_table(groups, assumptions=False):
    headers = ['Parameters', 'Scheme', 'Size (B)', 'Sign (ms)', 'Verify (ms)']
    if assumptions:
        headers.append('Assumption')
    body = []
    for parameter, rows in groups:
        for index, (cells, bold) in enumerate(rows):
            values = [('**' + str(cell) + '**') if bold and column < 4 else str(cell)
                      for column, cell in enumerate(cells)]
            body.append([parameter if index == 0 else ''] + values)
    return markdown_table(headers, body,
                          ['left', 'left'] + ['right'] * 3 + (['left'] if assumptions else []),
                          separate_groups=True)


def table(rows):
    by = {(r['implementation'], r['parameter']): r for r in rows}
    supplementary = has_supplementary_l3(rows)
    groups = []
    for parameter in COMMON:
        baseline = by['sdith-v3', parameter]
        current = []
        for name in DISPLAY_ORDER:
            variants = [parameter]
            if parameter.startswith('L3_') and name in DIRECT_ORDER[1:]:
                paper_variant = parameter.replace('L3_', 'L3_d3_')
                variants = [parameter, paper_variant] if supplementary else [paper_variant]
            for variant in variants:
                row = by[name, variant]
                title = TITLES[name]
                if len(variants) > 1:
                    title += ' (n=' + re.search(r'\bn=(\d+)', row['algorithm_parameters']).group(1) + ')'
                cells = [title, size_relative(row['signature_bytes'], baseline['signature_bytes'], name == 'sdith-v3')]
                cells += [relative(row[op], baseline[op], name == 'sdith-v3')
                          for op in ['sign_ms', 'verify_ms']]
                current.append((cells, name == 'sd-sdith-v3' and
                                variant not in ['L3_short', 'L3_fast']))
        groups.append((parameter.replace('_', '-'), current))
    return compact_table(groups)


def sd_parameters_table(rows):
    headers = ['Level', 'n', 'n-k', 'w', 'η', 'd']
    values = []
    levels = ['L1', 'L3', 'L3_d3', 'L5'] if has_supplementary_l3(rows) else ['L1', 'L3_d3', 'L5']
    for prefix in levels:
        candidates = [r for r in rows if r['implementation'] in DIRECT_ORDER[1:] and
                      r['parameter'] in [prefix + '_short', prefix + '_fast']]
        if not candidates:
            raise RuntimeError('missing SD parameters for ' + prefix)
        tuples = set()
        for row in candidates:
            parameters = dict(part.split('=', 1) for part in row['algorithm_parameters'].split(';'))
            tuples.add(tuple(int(parameters[key]) for key in ['n', 'r', 'w', 'eta', 'degree']))
        if len(tuples) != 1:
            raise RuntimeError('inconsistent SD parameters for ' + prefix)
        values.append([prefix.split('_')[0]] + [format(value, ',d') for value in tuples.pop()])
    return markdown_table(headers, values, ['left'] + ['right'] * 5)


def profile_table(rows, heading=2):
    by = {(r['implementation'], r['parameter']): r for r in rows}
    names = DISPLAY_ORDER
    headers = ['Stage', 'Scheme', 'short', 'fast', 'short', 'fast']
    sections = []
    levels = [('L1', 'L1'), ('L3', 'L3_d3'), ('L5', 'L5')]
    if has_supplementary_l3(rows):
        levels[1:2] = [('L3 (n=31900, η=11, d=4)', 'L3'),
                       ('L3 (n=20160, η=12, d=3)', 'L3_d3')]
    for level, prefix in levels:
        body = []
        for stage in STAGES + ['Total']:
            title = stage
            if stage == 'Total':
                title = '**Total**'
            for index, name in enumerate(names):
                cells = [TITLES[name]]
                for operation in ['sign', 'verify']:
                    for variant in ['short', 'fast']:
                        parameter = prefix + '_' + variant
                        baseline = by['sdith-v3', by['sd-sdith-v3', parameter]['baseline_parameter']]
                        row = baseline if name == 'sdith-v3' else by[name, parameter]
                        if row['profile_ms'] is None:
                            raise RuntimeError('missing profiling for ' + name)
                        if stage == 'Total':
                            value, base = row['profile_total_ms'][operation], baseline['profile_total_ms'][operation]
                        else:
                            value, base = row['profile_ms'][operation][stage], baseline['profile_ms'][operation][stage]
                        cells.append(('%.4f' % value) if not base else relative(value, base, name == 'sdith-v3'))
                if name == 'sd-sdith-v3' and prefix != 'L3':
                    cells = ['**' + cell + '**' for cell in cells]
                body.append([title if index == 0 else ''] + cells)
        sections.append('#' * heading + ' ' + level + '\n\n' +
                        markdown_table(headers, body, ['left', 'left'] + ['right'] * 4,
                                       groups=[(2, 4, 'Sign (ms)'), (4, 6, 'Verify (ms)')],
                                       separate_groups=True))
    return '\n'.join(sections)


def public_record(record):
    """Keep measurements intact and remove machine-local paths from exports."""
    prefixes = [(str(CACHE), '[build]'), (str(ROOT), '[source]'),
                (str(Path.home()), '[home]')]
    prefixes.sort(key=lambda item: len(item[0]), reverse=True)

    def clean(value):
        if isinstance(value, str):
            for prefix, replacement in prefixes:
                value = value.replace(prefix, replacement)
            # Shared libraries can resolve into another account's installation.
            return re.sub(r'/(?:home|Users)/[^/\s<>"\']+', '[home]', value)
        if isinstance(value, dict):
            return {clean(key): clean(item) for key, item in value.items()}
        if isinstance(value, (list, tuple)):
            return [clean(item) for item in value]
        return value

    return clean(record)


def write_results(record, destination=None, json_output=None):
    """Save SD parameters, combined size/time, detailed profiling, and raw samples."""
    if destination is None:
        parent = ROOT / 'results'
        parent.mkdir(exist_ok=True)
        stamp = datetime.now().strftime('%Y%m%d-%H%M%S-%f')
        destination = parent / stamp
    destination = Path(destination).resolve()
    destination.mkdir(parents=True, exist_ok=True)
    rows = record['timings']
    for row in rows:
        if row['profile_ms'] is None:
            continue
        if set(row['profile_ms']['sign']) != set(STAGES):
            raise RuntimeError('legacy phase data cannot be exported as five-stage profiling')
        if row['samples_ns'] != row['profile_total_samples_ns']:
            raise RuntimeError('benchmark and profiling must use the same calls')
        for stages, totals in zip(row['profile_samples_ns'], row['samples_ns']):
            if any(len(stages[i]) != len(STAGES) or sum(stages[i]) != totals[i] for i in range(2)):
                raise RuntimeError('phase boundaries do not cover the full call')
    environment = ('Measured on ' + record['machine'] + ' using GCC ' +
                   record['build']['compiler']['version'] + '. Times are arithmetic means over ' +
                   str(record['iterations']) + ' calls per operation.')
    if record.get('cpu') is not None:
        environment += ' Measurements were pinned to CPU ' + str(record['cpu']) + '.'
    note = SD_PARAMETERS_NOTE
    if has_supplementary_l3(rows):
        note = 'The paper uses n = 20,160 at L3. The n = 31,900 rows are supplementary. ' + note
    tables = {
        'parameters.md': '# SD parameters\n\n' + note + '\n\n' + sd_parameters_table(rows),
        'benchmark.md': '# Benchmark results\n\n' + environment + '\n\n**' + PERCENTAGES_NOTE +
            '**\n\n' + table(rows),
        'profiling.md': '# Profiling\n\n' + environment + '\n\n' + PROFILING_NOTE +
            '\n\n**' + PERCENTAGES_NOTE + '**\n\n' + profile_table(rows)}
    json_path = Path(json_output).resolve() if json_output else destination / 'samples.json'
    if json_path in [destination / filename for filename in tables]:
        raise RuntimeError('JSON output must not replace a Markdown table')
    for filename, contents in tables.items():
        (destination / filename).write_text(contents, encoding='utf-8')
    save(json_path, public_record(record))
    return destination, json_path


def validate_direct(model_rows=PAPER_ROWS):
    folder = CACHE / 'checks'
    folder.mkdir(exist_ok=True)
    result = []
    for index, parameter in enumerate(model_rows, 1):
        print(f'Checks [{index}/{len(model_rows)}]: ' +
              parameter.replace('_d3', ' (n=20160)').replace('_', '-'),
              file=sys.stderr, flush=True)
        prefixes = {}
        for name in DIRECT_ORDER[1:]:
            prefix = folder / (name + '-' + parameter)
            prefixes[name] = prefix
            output = subprocess.check_output([str(CACHE / 'bin' / (name + '-check')),
                parameter, str(prefix), 'write']).decode()
        hashes = {}
        for suffix in ['.pk', '.sk', '.sig']:
            data = [Path(str(prefixes[n]) + suffix).read_bytes() for n in DIRECT_ORDER[1:]]
            if data[0] != data[1]:
                raise RuntimeError('deterministic direct/optimized mismatch: ' + parameter + suffix)
            hashes[suffix] = hashlib.sha256(data[0]).hexdigest()
        for name, other in [('sd-sdith-v3-unoptimized', 'sd-sdith-v3'), ('sd-sdith-v3', 'sd-sdith-v3-unoptimized')]:
            output = subprocess.check_output([str(CACHE / 'bin' / (name + '-check')),
                parameter, str(prefixes[other]), 'read']).decode()
        result.append({'parameter': parameter, 'byte_identical': True,
                       'cross_verification': True, 'tamper_rejection': True, 'sha256': hashes})
    return result


def main():
    os.environ['LC_ALL'] = 'C'
    parser = argparse.ArgumentParser(description='Build and benchmark the SD implementations.')
    build_mode = parser.add_mutually_exclusive_group()
    build_mode.add_argument('--build-only', action='store_true',
                            help='build timing/profiling programs and validate; do not benchmark')
    build_mode.add_argument('--check-only', action='store_true',
                            help='build timing programs and validate; do not benchmark')
    parser.add_argument('--iterations', type=int, default=1000)
    parser.add_argument('--include-l3-31900', action='store_true',
                        help='also check and benchmark the supplementary L3 set (n=31900)')
    parser.add_argument('--control-iterations', type=int, default=100,
                        help='uninstrumented control samples per instance; default: 100')
    parser.add_argument('--warmup-ms', type=int, default=100,
                        help='minimum warmup duration for each operation; default: 100 ms')
    parser.add_argument('--cpu', type=int, help='pin measurements to this CPU; default: no affinity change')
    parser.add_argument('--jobs', type=int, default=2, help='parallel build jobs; default: 2')
    parser.add_argument('--results-dir', type=Path,
                        help='result directory; default: results/<timestamp> under the bundle root')
    parser.add_argument('--output', type=Path,
                        help='JSON output path; default: samples.json in the result directory')
    args = parser.parse_args()
    model_rows = ALL_ROWS if args.include_l3_31900 else PAPER_ROWS
    if not 1 <= args.iterations <= 1000000:
        parser.error('iterations must be in 1..1000000')
    if not 1 <= args.control_iterations <= 1000000:
        parser.error('control-iterations must be in 1..1000000')
    if not 1 <= args.warmup_ms <= 60000:
        parser.error('warmup-ms must be in 1..60000')
    if args.jobs < 1:
        parser.error('jobs must be a positive integer')
    if platform.system() != 'Linux' or platform.machine() not in ['x86_64', 'amd64']:
        parser.error('the optimized native backends require Linux x86-64')
    cpu_info = Path('/proc/cpuinfo').read_text(encoding='utf-8')
    cpu_model = next((line.split(':', 1)[1].strip() for line in cpu_info.splitlines()
                      if line.split(':', 1)[0].strip() == 'model name'), platform.machine())
    flags = cpu_info.split('flags', 1)[1].split('\n', 1)[0].split()
    if not {'avx2', 'aes', 'pclmulqdq'}.issubset(flags):
        parser.error('AVX2, AES-NI and PCLMUL are required')
    allowed = sorted(os.sched_getaffinity(0))
    cpu = args.cpu
    if cpu is not None and cpu not in allowed:
        parser.error('requested CPU is outside the allowed CPU set: ' +
                     ','.join(str(c) for c in allowed))
    pinned = False
    try:
        build_steps = 1 + len(DIRECT_ORDER)
        build_total = build_steps + (0 if args.check_only else 2 + len(DIRECT_ORDER))
        programs, build_record = build(args.jobs, build_total=build_total)
        checks = validate_direct(model_rows)
        if args.check_only:
            if args.output:
                save(args.output, public_record({'build': build_record, 'checks': checks, 'complete': True}))
            print('Build completed.')
            return
        profile_programs, profile_build = make_programs(
            ROOT, CACHE, programs, build_record, TITLES,
            build_offset=build_steps, build_total=build_total)
        print('Build completed.', file=sys.stderr, flush=True)
        if args.build_only:
            if args.output:
                save(args.output, public_record({'build': build_record, 'profile_build': profile_build,
                                   'checks': checks, 'complete': True}))
            print('Run the benchmark: bash bench/bench.sh --iterations 1000')
            return
        if cpu is not None:
            os.sched_setaffinity(0, {cpu})
            pinned = True
        rows = measure(args.iterations, args.warmup_ms, programs, profile_programs,
                       args.control_iterations, model_rows)
        record = {'iterations': args.iterations, 'warmup_ms_per_operation': args.warmup_ms, 'cpu': cpu,
                'cpu_affinity': sorted(os.sched_getaffinity(0)),
                'machine': cpu_model, 'build': build_record, 'timings': rows,
                'complete': True, 'checks': checks, 'comparison': 'sdith', 'valid_signature_count': sum(r['valid_signature_count'] for r in rows),
                'tamper_checks': sum(r.get('tamper_checks', 2) for r in rows), 'profiling': True, 'profile_build': profile_build,
                'profile_stages': STAGES, 'profile_same_calls_as_total': True,
                'profile_same_inputs_as_total': True,
                'profile_partition_same_instrumented_calls': True,
                'control_iterations': args.control_iterations,
                'overall_timing_source_by_implementation': {
                    n: 'same_calls_as_profiling' for n in programs},
                'control_within_one_percent': all(r.get('control_within_one_percent', True) for r in rows)}
        destination, json_path = write_results(record, args.results_dir, args.output)
        print('Results: ' + str(destination))
    finally:
        if pinned:
            os.sched_setaffinity(0, set(allowed))


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        print(str(error), file=sys.stderr)
        sys.exit(1)
