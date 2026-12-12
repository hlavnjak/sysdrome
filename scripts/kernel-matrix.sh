#!/bin/sh
# Run the system tests under several kernels, each in a throwaway VM that
# shares this machine's filesystem (virtme-ng: https://github.com/arighi/virtme-ng).
#
#   scripts/kernel-matrix.sh              # the default set below
#   scripts/kernel-matrix.sh v6.6 v6.12   # chosen versions
#
# Needs virtme-ng, QEMU and (for bearable speed) KVM. Kernels are fetched by
# `vng --run <version>`. Build first, as your own user: cargo build --release.
set -eu

cd "$(dirname "$0")/.."
[ -x target/release/sysdromed ] || { echo "build first: cargo build --release" >&2; exit 2; }

if [ "$#" -eq 0 ]; then
	set -- v5.15 v6.1 v6.6 v6.12
fi

failed=""
for kernel in "$@"; do
	echo "=== kernel ${kernel} ==="
	# Root inside the VM, so no setcap is needed there.
	if vng --run "${kernel}" --user root -- \
		python3 -m pytest tests -q -p no:cacheprovider; then
		echo "=== ${kernel}: ok ==="
	else
		echo "=== ${kernel}: FAILED ==="
		failed="${failed} ${kernel}"
	fi
done

if [ -n "${failed}" ]; then
	echo "failed on:${failed}" >&2
	exit 1
fi
echo "all kernels passed: $*"
