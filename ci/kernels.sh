#!/usr/bin/env bash
# Runs the beeper tests on older kernels than the host's, each booted in a VM
# with virtme-ng. The test binaries are built once on the host and run as root
# in the guest, which shares the host's root file system read-only.
#
# Usage: ci/kernels.sh [cargo profile] <mainline version>...
#   e.g. ci/kernels.sh dev v6.6.160 v6.6.165
#
# A version names a directory of https://kernel.ubuntu.com/mainline/. Its
# kernel image and modules are downloaded once into $KERNEL_CACHE (default
# ./target/kernels). The modules are installed into /lib/modules, so that
# virtme-ng can load what the guest needs.
#
# Needs: qemu-system-{x86,arm}, virtme-ng, sudo. With /dev/kvm the guests run
# under KVM; without it they are emulated, which is slow but works.
set -euo pipefail

profile=dev
if [[ $# -gt 0 && $1 != v* ]]; then
    profile=$1
    shift
fi
[[ $# -gt 0 ]] || { echo "usage: $0 [profile] <mainline version>..." >&2; exit 2; }

root=$(cd "$(dirname "$0")/.." && pwd)
cache=${KERNEL_CACHE:-$root/target/kernels}
mainline=https://kernel.ubuntu.com/mainline
mkdir -p "$cache"

case $(uname -m) in
    x86_64) arch=amd64 ;;
    aarch64) arch=arm64 ;;
    *) echo "unsupported architecture $(uname -m)" >&2; exit 2 ;;
esac

vng_opts=(--user root --cpus 2 --memory 2G)
if [[ ! -w /dev/kvm ]]; then
    echo "no usable /dev/kvm: emulating the guests (slow)" >&2
    vng_opts=(--user root --cpus 4 --memory 3G --disable-kvm)
    # Without KVM, QEMU defaults to a CPU too old for these kernels on arm64,
    # and virtme-ng asks for the host's interrupt controller, which needs KVM.
    if [[ $arch == arm64 ]]; then
        vng_opts+=(--qemu-opts="-cpu cortex-a72 -machine gic-version=3")
    fi
fi

# Downloads kernel $1 and prints the path of its image.
fetch_kernel() {
    local version=$1 dir=$cache/$1
    if [[ ! -f $dir/image ]]; then
        mkdir -p "$dir"
        local listing debs
        listing=$(curl -fsSL "$mainline/$version/")
        debs=$(grep -oE "$arch/linux-(image-unsigned|modules)-[^\"]+-generic_[^\"]+\.deb" <<<"$listing" | sort -u)
        [[ $(wc -l <<<"$debs") -eq 2 ]] || { echo "no $arch build of $version" >&2; return 1; }
        for deb in $debs; do curl -fsSL -o "$dir/$(basename "$deb")" "$mainline/$version/$deb"; done

        dpkg-deb -x "$dir"/linux-image-unsigned-*.deb "$dir/pkg"
        local vmlinuz
        vmlinuz=$(ls "$dir"/pkg/boot/vmlinuz-*)
        # arm64 images are gzip compressed, which virtme-ng can't read the version of.
        if [[ $arch == arm64 ]]; then zcat "$vmlinuz" >"$dir/image"; else cp "$vmlinuz" "$dir/image"; fi
        rm -rf "$dir/pkg"
    fi
    if ! ls -d /lib/modules/*"$(basename "$(ls "$dir"/linux-modules-*.deb)" | cut -d- -f3-4)"* >/dev/null 2>&1; then
        sudo dpkg -i "$dir"/linux-modules-*.deb >/dev/null
    fi
    echo "$dir/image"
}

# Builds the tests and writes "<name> <path>" for every test binary.
build_tests() {
    (cd "$root" && cargo test --profile="$profile" --locked -p beeper --all-features --no-run --message-format=json) |
        python3 -c '
import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    if msg.get("reason") == "compiler-artifact" and msg.get("executable") and msg["profile"]["test"]:
        print(msg["target"]["name"], msg["executable"])'
}

tests=$(mktemp -d)
trap 'rm -rf "$tests"' EXIT
build_tests >"$tests/list"
echo "test binaries: $(cut -d' ' -f1 "$tests/list" | tr '\n' ' ')"

# The script each guest runs. It prints one summary line per binary.
cat >"$tests/guest.sh" <<EOF
cd $root/beeper
status=0
while read -r name exe; do
    # A parser the kernel mishandles can leave a test waiting for a reply forever.
    if timeout ${TEST_TIMEOUT:-900} "\$exe" --test-threads=1 >"$tests/\$name.log" 2>&1; then
        echo "  \$name: \$(grep '^test result' "$tests/\$name.log" | tail -1)"
    else
        status=1
        echo "  \$name: \$(grep '^test result' "$tests/\$name.log" | tail -1)"
        grep -E '^test .* FAILED$' "$tests/\$name.log" | head -20 | sed 's/^/    /'
        # The verifier's reason for the first program it rejected, if any.
        grep -m1 -B3 'END PROG LOAD LOG' "$tests/\$name.log" | grep -vE 'processed|END PROG' | tail -2 | sed 's/^/    verifier: /'
    fi
done <"$tests/list"
echo \$status >"$tests/status"
EOF

failed=()
for version in "$@"; do
    image=$(fetch_kernel "$version")
    echo "== $version"
    rm -f "$tests/status"
    # Some kernels wedge on a test rather than fail it, so a whole guest gets a deadline too.
    timeout "${KERNEL_TIMEOUT:-1800}" vng -r "$image" "${vng_opts[@]}" --rwdir "$tests" \
        --exec "uname -r && bash $tests/guest.sh" || true
    # The guest's own verdict: virtme-ng's exit code doesn't say whether the tests passed.
    [[ $(cat "$tests/status" 2>/dev/null) == 0 ]] || failed+=("$version")
done

if [[ ${#failed[@]} -gt 0 ]]; then
    echo "failed on: ${failed[*]}" >&2
    exit 1
fi
echo "passed on: $*"
