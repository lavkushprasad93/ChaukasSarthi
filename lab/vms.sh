#!/bin/bash
# Creates and controls the two machines of the lab with QEMU/KVM. Runs as root on Linux, or on Windows
# in a WSL 2 distribution of its own. docs/LAB.md lists the downloads.
# usage: vms.sh FOLDER network | wazuh | windows | screen NAME FILE.png | stop NAME
#
# FOLDER holds the downloads. Disks are kept in /var/lib/sarthi-lab.
#
# Both machines are only connected to the bridge "lab0", which leads nowhere: they see each other and
# this system, but not the internet or the home network.
set -euo pipefail
lab=$1
disks=/var/lib/sarthi-lab
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$disks"

start() { # name, memory in MB, processors, last part of the network card's address, more options
  local name=$1 memory=$2 cpus=$3 card=$4
  shift 4
  qemu-system-x86_64 -name "$name" -machine q35,accel=kvm -m "$memory" -smp "$cpus" \
    -cpu host,hv_relaxed,hv_vapic,hv_spinlocks=0x1fff,hv_time -rtc base=utc \
    -drive "file=$disks/$name.qcow2,if=none,id=disk,cache=writeback,discard=unmap" \
    -device ide-hd,bus=ide.0,drive=disk,bootindex=1 \
    -nic "bridge,br=lab0,model=e1000e,mac=52:54:00:00:56:$card" \
    -display none -vga std -monitor "unix:$disks/$name.monitor,server,nowait" \
    -serial "file:$disks/$name.console" -daemonize "$@"
}

case $2 in
  network)
    ip link show lab0 >/dev/null 2>&1 || ip link add lab0 type bridge
    ip address replace 192.168.56.1/24 dev lab0
    ip link set lab0 up
    mkdir -p /etc/qemu
    echo "allow lab0" > /etc/qemu/bridge.conf
    ;;
  wazuh)
    if [ ! -f "$disks/wazuh.qcow2" ]; then
      [ -f "$disks/key" ] || ssh-keygen -q -t ed25519 -N "" -C lab -f "$disks/key"
      tar -xOJf "$lab/src/debian-13.tar.xz" disk.raw > "$disks/disk.raw"
      qemu-img convert -O qcow2 "$disks/disk.raw" "$disks/wazuh.qcow2"
      rm "$disks/disk.raw"
      qemu-img resize -q "$disks/wazuh.qcow2" 12G
      # Account, SSH key and address, which the cloud image reads from a disk named "cidata".
      seed=$(mktemp -d)
      cat > "$seed/user-data" <<EOF
#cloud-config
ssh_pwauth: false
users:
  - name: lab
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    ssh_authorized_keys:
      - $(cat "$disks/key.pub")
EOF
      cat > "$seed/network-config" <<'EOF'
version: 2
ethernets:
  lan:
    match: {name: "en*"}
    addresses: [192.168.56.20/24]
EOF
      printf 'instance-id: sarthi-wazuh\nlocal-hostname: sarthi-wazuh\n' > "$seed/meta-data"
      xorriso -as mkisofs -quiet -V cidata -J -R -o "$disks/seed.iso" "$seed"
    fi
    start wazuh 1024 2 20 \
      -drive "file=$disks/seed.iso,if=none,id=seed,media=cdrom,readonly=on" -device ide-cd,bus=ide.1,drive=seed
    ;;
  windows)
    if [ ! -f "$disks/windows.qcow2" ]; then
      [ -f "$disks/password" ] || (umask 077 && head -c 12 /dev/urandom | base64 | tr '+/' 'xy' > "$disks/password")
      payload=$(mktemp -d)
      cp -r "$lab/payload/." "$here/setup-windows.ps1" "$here/run-tests.ps1" "$here/tests.csv" "$payload"
      sed "s/PASSWORD/$(cat "$disks/password")/" "$here/answers.xml" > "$payload/autounattend.xml"
      xorriso -as mkisofs -quiet -V payload -iso-level 3 -J -joliet-long -R -o "$disks/payload.iso" "$payload"
      qemu-img create -q -f qcow2 "$disks/windows.qcow2" 40G
    fi
    start windows 2048 4 30 \
      -drive "file=$lab/iso/server2022-eval.iso,if=none,id=setup,media=cdrom,readonly=on" \
      -device ide-cd,bus=ide.1,drive=setup,bootindex=2 \
      -drive "file=$disks/payload.iso,if=none,id=payload,media=cdrom,readonly=on" \
      -device ide-cd,bus=ide.2,drive=payload
    ;;
  screen) echo "screendump $4 -f png" | socat - "UNIX-CONNECT:$disks/$3.monitor" > /dev/null ;;
  stop) echo system_powerdown | socat - "UNIX-CONNECT:$disks/$3.monitor" > /dev/null ;;
esac
