#!/bin/bash
# fnvm fpk 离线打包脚本（复刻 fnpack 1.2.3 产物格式）
# 用法: bash build.sh [输出路径] [x86|arm]   默认输出到 ./fnvm-<arch>.fpk
# 产物结构: gzip tar，内含 manifest / app.tgz / cmd / config / wizard / ICON*
#           manifest 末尾 checksum = md5(app.tgz)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
ARCH_RAW="${2:-${FNVM_ARCH:-x86}}"
case "$ARCH_RAW" in
  x86|x86_64|amd64) ARCH="x86" ;;
  arm|arm64|aarch64) ARCH="arm" ;;
  *) echo "用法: bash build.sh [输出路径] [x86|arm]" >&2; exit 2 ;;
esac
OUT="${1:-$ROOT/fnvm-$ARCH.fpk}"
case "$OUT" in /*) ;; *) OUT="$PWD/$OUT" ;; esac   # 相对路径先转绝对，避免下面 cd "$TMP" 后打进临时目录
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

md5file() {
  if command -v md5sum >/dev/null 2>&1; then md5sum "$1" | awk '{print $1}'
  else md5 -q "$1"; fi
}

# fnpack 产物记录 root:root 属主，尽量复刻（GNUTar/bsdtar 语法不同）
TV="$(tar --version 2>/dev/null | head -1)"
if echo "$TV" | grep -qi bsdtar; then OWNER=(--uid 0 --gid 0 --uname root --gname root)
elif echo "$TV" | grep -qi "GNU tar"; then OWNER=(--owner=root --group=root --numeric-owner)
else OWNER=(); fi

# 1. app.tgz：根为 ./ui 与 ./server（与 fnOS 解包到 $TRIM_APPDEST 的契约一致）
mkdir -p "$TMP/app"
cp -R "$ROOT/app/ui" "$ROOT/app/server" "$TMP/app/"
chmod +x "$TMP/app/server/verify_macos_support.sh"
if [ "$ARCH" = "arm" ]; then
  # ARM 包不携带仅 x86_64 宿主可执行的 macserial
  rm -f "$TMP/app/server/bootkit/macserial"
fi
# 剔除本地自测/语法检查留下的 __pycache__ 等构建垃圾
find "$TMP/app" -type d -name '__pycache__' -prune -exec rm -rf {} + 2>/dev/null || true
find "$TMP/app" -type f \( -name '*.pyc' -o -name '.DS_Store' \) -delete 2>/dev/null || true
( cd "$TMP/app" && tar "${OWNER[@]}" -czf "$TMP/app.tgz" ./ui ./server )

# 2. 组装 fpk 顶层
cp -R "$ROOT/cmd" "$ROOT/config" "$ROOT/wizard" "$TMP/"
cp "$ROOT/ICON.PNG" "$ROOT/ICON_256.PNG" "$TMP/"
chmod +x "$TMP/cmd/"*
CHK="$(md5file "$TMP/app.tgz")"
# manifest 的 checksum 必须与本次 app.tgz 精确一致
sed -e "s/^checksum .*/checksum = $CHK/" -e "s/^platform .*/platform = $ARCH/" "$ROOT/manifest" > "$TMP/manifest"
grep -q "^checksum = $CHK$" "$TMP/manifest"
grep -q "^platform = $ARCH$" "$TMP/manifest"

# 3. 打成 fpk
( cd "$TMP" && tar "${OWNER[@]}" -czf "$OUT" ./manifest ./app.tgz ./cmd ./config ./wizard ./ICON.PNG ./ICON_256.PNG )
echo "KS_BUILD_OK {\"fpk\":\"$OUT\",\"arch\":\"$ARCH\",\"size\":$(wc -c < "$OUT" | tr -d ' '),\"md5\":\"$(md5file "$OUT")\",\"checksum\":\"$CHK\"}"
