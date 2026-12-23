#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
export CGO_ENABLED=0 GOWORK=off
case "${1:-}" in
 darwin-arm64) export GOOS=darwin GOARCH=arm64; bin=p-box-core;;
 darwin-x64) export GOOS=darwin GOARCH=amd64; bin=p-box-core;;
 win32-arm64) export GOOS=windows GOARCH=arm64; bin=p-box-core.exe;;
 win32-x64)
 export GOOS=windows GOARCH=amd64; bin=p-box-core.exe
 drv=source/common/windivert/assets/WinDivert64.sys
 if [ ! -e "$drv" ];then
  tmp=$(mktemp -d);trap 'rm -rf "$tmp"' EXIT
  curl --proto '=https' --proto-redir '=https' -fsSL -o "$tmp/driver.zip" https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip
  unzip -p "$tmp/driver.zip" '*/x64/WinDivert64.sys' > "$tmp/driver.sys"
  mv "$tmp/driver.sys" "$drv"
 fi
 echo "8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2  $drv" | shasum -a 256 -c -
 ;;
 *) echo 'Specify darwin-arm64, darwin-x64, win32-x64 or win32-arm64' >&2;exit 2;;
esac
mkdir -p "out/$1"
cd source
go build -mod=readonly -trimpath -buildvcs=false \
 -ldflags '-X github.com/sagernet/sing-box/constant.Version=1.14.10 -s -w -buildid=' \
 -tags=with_gvisor,with_quic,with_dhcp,with_wireguard,with_utls,with_acme,with_clash_api,with_v2ray_api,with_tailscale \
 -o "../out/$1/$bin" ./cmd/sing-box
go build -mod=readonly -trimpath -buildvcs=false -ldflags '-s -w -buildid=' \
 -o "../out/$1/tun-agent.bin" ./cmd/tun-agent
