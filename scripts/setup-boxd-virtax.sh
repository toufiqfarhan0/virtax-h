#!/usr/bin/env bash
# Prepare a boxd VM or Ubuntu 24.04/26.04 Linux KVM server for a single-node Virtax cluster.
# Run this ON your Linux server (over SSH), then follow the printed commands to print VIRTAX_API & VIRTAX_API_KEY.
set -euo pipefail

echo "=== 1. Preflight check ==="
rel="$(uname -r)"
echo "OS:     $(. /etc/os-release && echo "$PRETTY_NAME")"
echo "Arch:   $(uname -m)"
echo "Kernel: $rel"
ls -l /dev/kvm
if [ ! -e /proc/modules ]; then
  echo "ERROR: kernel $rel cannot load modules. Do a cold reboot (e.g. boxd machine reboot <name>)." >&2
  exit 1
fi

echo "=== 2. Install DKMS and matching kernel headers ==="
sudo apt-get update
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y dkms "linux-headers-$rel" curl
echo "Headers ready in /lib/modules/$rel/build"

echo "=== 3. Download virtax-install and vx CLI ==="
mkdir -p ~/virtax-one
cd ~/virtax-one
if [ ! -x ./virtax-install ]; then
  curl -fsSL https://storage.googleapis.com/virtax-releases/install-virtax-install.sh | sh
fi
if ! command -v vx >/dev/null 2>&1; then
  curl -fsSL https://storage.googleapis.com/virtax-releases/install-vx.sh | sh
fi

echo "=== 4. Generate single-node cluster.toml (if missing) ==="
if [ ! -f ./cluster.toml ]; then
  ./virtax-install init --example single-node
fi

cat <<'EOF'

Next steps on this server:
  1. Edit ~/virtax-one/cluster.toml with this server's IP/host and SSH user.
  2. Preview install:  cd ~/virtax-one && ./virtax-install up cluster.toml --dry-run
  3. Install cluster:  cd ~/virtax-one && ./virtax-install up cluster.toml
  4. Create API key:   vx key create
  5. Copy the printed values into your local repo's .env and web/.env.local:
       VIRTAX_API=<your-api-hostname-or-ip>
       VIRTAX_API_KEY=<secret-printed-once-by-vx-key-create>
EOF
