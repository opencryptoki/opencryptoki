#!/bin/bash
#
# Build and test openCryptoki in CI.
#
# This script is used by .github/workflows/ci.yml for all architectures, both
# for native runners and for QEMU based emulation (run-on-arch-action).
#
# Required environment variables:
#   CONFIG_OPTS   options passed to ./configure
# Optional environment variables:
#   CC            compiler to use (gcc or clang)
#   CFLAGS        compiler flags
#   LIBICA_GIT    git URL of libica; if set, libica is built from source and
#                 installed instead of using the distribution's libica
#                 packages, and openCryptoki is configured with --with-libica
#   RUN_TESTCASES set to 0 to skip the (slow) make ci-installcheck tests; only
#                 'make check' is run in that case

set -eo pipefail

SUDO=""
if [ "$(id -u)" -ne 0 ]; then
    SUDO="sudo"
fi

export DEBIAN_FRONTEND=noninteractive
ARCH="$(uname -m)"
. /etc/os-release

CC="${CC:-gcc}"
RUN_TESTCASES="${RUN_TESTCASES:-1}"

echo "::group::Install dependencies"
if [[ "$CONFIG_OPTS" == *"--host=i686"* ]] || [[ "$CONFIG_OPTS" == *"--host=i386"* ]]; then
    $SUDO dpkg --add-architecture i386
    $SUDO apt-get -qq update
    PKGS="build-essential gcc-multilib autoconf automake libtool pkg-config flex bison \
          libssl-dev:i386 openssl expect libldap-dev:i386 wget libudev-dev:i386 \
          autoconf-archive libcap-dev:i386 pv curl jq sudo procps psmisc python3"
    export PKG_CONFIG_PATH="/usr/lib/i386-linux-gnu/pkgconfig"
    $SUDO apt-get install -y --no-install-recommends $PKGS
else
    PKGS="build-essential autoconf automake libtool pkg-config flex bison \
          libssl-dev openssl expect libldap2-dev wget libudev-dev \
          autoconf-archive libcap-dev pv curl jq sudo procps psmisc python3"
    if [ "$CC" = "clang" ]; then
        PKGS="$PKGS clang"
    fi
    if [[ "$CONFIG_OPTS" == *"--enable-sanitizer"* ]]; then
        # configure links with -lasan and -lubsan, which needs the runtime
        # libraries and the libgcc development package providing the .so links
        PKGS="$PKGS libasan8 libubsan1 libgcc-$(gcc -dumpversion | cut -d. -f1)-dev"
    fi
    if [ "$ARCH" != "x86_64" ]; then
        PKGS="$PKGS trousers libtspi-dev"
    fi
    if [ "$ARCH" = "s390x" ] && [ -z "$LIBICA_GIT" ]; then
        if [ "$VERSION_ID" = "20.04" ]; then
            PKGS="$PKGS libica3 libica-dev"
        else
            PKGS="$PKGS libica4 libica-dev"
        fi
    fi
    $SUDO apt-get -qq update
    $SUDO apt-get install -y --no-install-recommends $PKGS
fi
echo "::endgroup::"

export CC

if [ -n "$LIBICA_GIT" ]; then
    echo "::group::Build and install libica"
    LIBICA_DIR="$(mktemp -d)/libica"
    git clone --depth 1 "$LIBICA_GIT" "$LIBICA_DIR"
    # Don't apply the openCryptoki CFLAGS (e.g. -Werror) to libica
    (
        unset CFLAGS
        cd "$LIBICA_DIR"
        ./bootstrap.sh
        ./configure --enable-fips
        make -j "$(nproc)" V=0
        $SUDO make install
    )
    $SUDO ldconfig
    # --with-libica expects the libica build directory
    CONFIG_OPTS="$CONFIG_OPTS --with-libica=$LIBICA_DIR"
    echo "::endgroup::"
fi

echo "::group::Bootstrap"
./bootstrap.sh
echo "::endgroup::"

echo "::group::Configure and build"
openssl version
./configure --silent $CONFIG_OPTS
make -j "$(nproc)" V=0
echo "::endgroup::"

# With RUN_TESTCASES=1, 'make ci-installcheck' runs 'make check' itself
# (installcheck-local depends on it), so don't run it twice.
if [ "$RUN_TESTCASES" != "1" ]; then
    echo "::group::make check"
    make check V=0
    echo "::endgroup::"
    echo "Skipping install and testcases (RUN_TESTCASES=$RUN_TESTCASES)"
    exit 0
fi

echo "::group::Install and start pkcsslotd"
$SUDO make install
$SUDO ldconfig
$SUDO pkcsslotd
if ! $SUDO pkcsconf -i; then
    # pkcsslotd logs to syslog only, which does not exist in plain containers
    echo "pkcsconf failed, diagnostics follow"
    ps -ef | grep '[p]kcsslotd' || echo "pkcsslotd is NOT running"
    ipcs -m || true
    $SUDO ls -la /run/opencryptoki /usr/local/var/lock/opencryptoki || true
    $SUDO ls -la /usr/local/var/log/opencryptoki || true
    exit 1
fi
$SUDO pkcsconf -s
$SUDO pkcsconf -t
echo "::endgroup::"

# Run all tests even if one step fails, and report the combined result.
rc=0

echo "::group::make ci-installcheck"
$SUDO make ci-installcheck V=0 VERBOSE=1 || rc=1
echo "::endgroup::"

echo "::group::make ci-check-results"
$SUDO make ci-check-results || rc=1
echo "::endgroup::"

# Stop the ICSF mock server and clean up; this also removes the log-*.txt
# files, so it must run after ci-check-results. Failures are ignored.
echo "::group::make ci-cleanup"
$SUDO make ci-cleanup || true
echo "::endgroup::"

if [ "$rc" -ne 0 ]; then
    echo "One or more test steps failed"
fi
exit "$rc"
