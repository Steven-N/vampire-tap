#!/bin/sh
# Gives a GitHub machine up to 24 GB of swap space without filling the root disk.
set -eu

# Reclaim ~25-30 GB of unused preinstalled SDKs on GitHub-hosted Ubuntu runners.
sudo rm -rf \
  /usr/share/dotnet \
  /usr/local/lib/android \
  /opt/ghc \
  /opt/hostedtoolcache/CodeQL \
  /usr/local/share/boost \
  /usr/local/share/powershell \
  /usr/local/.ghcup || true

sudo swapoff -a || true
sudo rm -f /mnt/swapfile /swapfile

# Prefer /mnt (large ephemeral SSD on Azure ubuntu-24.04 runners); fall back to / with >=14 GB headroom.
mnt_avail=$(df -BG --output=avail /mnt 2>/dev/null | tail -n1 | tr -dc '0-9' || echo 0)
root_avail=$(df -BG --output=avail / | tail -n1 | tr -dc '0-9')

if mountpoint -q /mnt 2>/dev/null && [ "${mnt_avail:-0}" -ge 26 ]; then
  swap_path=/mnt/swapfile
  swap_gb=24
else
  swap_path=/swapfile
  swap_gb=$((root_avail - 14))
  [ "$swap_gb" -gt 24 ] && swap_gb=24
  [ "$swap_gb" -lt 4 ] && swap_gb=4
fi

echo "Creating ${swap_gb}G swap at ${swap_path} (root free: ${root_avail}G, /mnt free: ${mnt_avail}G)"
sudo fallocate -l "${swap_gb}G" "$swap_path"
sudo chmod 600 "$swap_path"
sudo mkswap "$swap_path"
sudo swapon "$swap_path"
df -h / /mnt 2>/dev/null || df -h /
free -g
