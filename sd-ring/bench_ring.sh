#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

if [[ $# -gt 1 ]]; then
  echo "usage: $0 [LOG2_RING_SIZE]" >&2
  exit 1
fi

ring_log_size="${1:-6}"
if [[ ! "$ring_log_size" =~ ^(6|10|12|14|16|18|20)$ ]]; then
  echo "LOG2_RING_SIZE must be one of 6, 10, 12, 14, 16, 18, 20" >&2
  exit 1
fi

repetitions="${BENCH_REPETITIONS:-50}"
if [[ ! "$repetitions" =~ ^[1-9][0-9]*$ ]]; then
  echo "BENCH_REPETITIONS must be a positive integer" >&2
  exit 1
fi

cpu_set="${BENCH_CPU_SET:-}"
if [[ -n "$cpu_set" && ! "$cpu_set" =~ ^[0-9]+$ ]]; then
  echo "BENCH_CPU_SET must name exactly one logical CPU (for example: 0)" >&2
  exit 1
fi

build_dir="build_ring_bench"
if [[ ! -f "$build_dir/build.ninja" || ! -d "$build_dir/meson-info" ]]; then
  meson setup "$build_dir" --buildtype=release -Db_lto=true -Denable_profile=false
elif [[ "${BENCH_RECONFIGURE:-0}" == "1" ]]; then
  meson setup --reconfigure "$build_dir" --buildtype=release -Db_lto=true -Denable_profile=false
fi

meson compile -C "$build_dir" --jobs 1 test/bench_ring_signature >/dev/null

if [[ "${BENCH_BUILD_ONLY:-0}" == "1" ]]; then
  meson compile -C "$build_dir" --jobs 1 test/tests >/dev/null
  exec "./$build_dir/test/tests" '[ring][sign],[ring][selector][parameters]'
fi

bench_bin="./$build_dir/test/bench_ring_signature"
host_os="$(uname -s)"
case "$host_os" in
  Linux)
    if [[ -n "$cpu_set" ]]; then
      if ! command -v taskset >/dev/null 2>&1; then
        echo "taskset is required when BENCH_CPU_SET is set" >&2
        exit 1
      fi
      taskset -c "$cpu_set" "$bench_bin" "$ring_log_size" "$repetitions"
    else
      "$bench_bin" "$ring_log_size" "$repetitions"
    fi
    ;;
  Darwin)
    if [[ -n "$cpu_set" ]]; then
      echo "BENCH_CPU_SET is ignored on macOS; running without CPU pinning" >&2
    fi
    "$bench_bin" "$ring_log_size" "$repetitions"
    ;;
  *)
    echo "unsupported benchmark host: $host_os" >&2
    exit 1
    ;;
esac
