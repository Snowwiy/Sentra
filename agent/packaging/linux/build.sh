#!/usr/bin/env bash
# Build the Linux distribution of Sentra Agent (only the agent: no server code, no secrets).
#
#   agent/packaging/linux/build.sh                  # dist/ tarball + .deb, x86_64
#   agent/packaging/linux/build.sh --arch aarch64
#   agent/packaging/linux/build.sh --psutil-wheel path/to/psutil-*.whl   # offline
#
# Outputs in <repo>/dist (not tracked by git):
#   sentra-agent-<version>-linux-<arch>.tar.gz   installer + runtime
#   sentra-agent_<version>_<amd64|arm64>.deb     same runtime as a Debian package
#   *.sha256
# Reproducible: same sources + same psutil wheel + same SOURCE_DATE_EPOCH = same bytes.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AGENT_DIR="$(cd "$HERE/../.." && pwd)"
REPO_DIR="$(cd "$AGENT_DIR/.." && pwd)"
OUT_DIR="$REPO_DIR/dist"
ARCH="x86_64"
PSUTIL_VERSION="7.2.2"
PSUTIL_WHEEL=""
BUILD_DEB=1
PYTHON_BUILD="${PYTHON:-python3}"

while [ $# -gt 0 ]; do
  case "$1" in
    --arch) ARCH="$2"; shift 2 ;;
    --out) OUT_DIR="$2"; shift 2 ;;
    --psutil-wheel) PSUTIL_WHEEL="$2"; shift 2 ;;
    --no-deb) BUILD_DEB=0; shift ;;
    -h|--help) sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

case "$ARCH" in
  x86_64) DEB_ARCH="amd64"; WHEEL_PLATFORM="manylinux2014_x86_64" ;;
  aarch64) DEB_ARCH="arm64"; WHEEL_PLATFORM="manylinux2014_aarch64" ;;
  *) echo "unsupported --arch $ARCH (x86_64, aarch64)" >&2; exit 2 ;;
esac

# tr -d '\r': un pyproject.toml con CRLF (clon en Windows) dejaría "0.2.1\r" en el nombre
# del paquete y en DEBIAN/control.
VERSION="$(tr -d '\r' < "$AGENT_DIR/pyproject.toml" | sed -n 's/^version = "\(.*\)"/\1/p' | head -1)"
case "$VERSION" in
  ''|*[!0-9A-Za-z.+~-]*) echo "invalid version in pyproject.toml: '$VERSION'" >&2; exit 1 ;;
esac
# Fixed timestamps for reproducible archives: last commit time if available, else a constant.
if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
  SOURCE_DATE_EPOCH="$(git -C "$REPO_DIR" log -1 --format=%ct 2>/dev/null || echo 1790000000)"
fi
export SOURCE_DATE_EPOCH

# Copia un fichero de texto ejecutado en Linux quitando los CR (Fase 5C.1): aunque
# .gitattributes fija LF, una copia ya extraída con CRLF no debe producir un paquete roto.
install_lf() {
  local mode="$1" src="$2" dest="$3"
  tr -d '\r' < "$src" > "$dest"
  chmod "$mode" "$dest"
}

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
NAME="sentra-agent-$VERSION-linux-$ARCH"
STAGE="$WORK/$NAME"
mkdir -p "$STAGE/payload/lib" "$OUT_DIR"

# 1. psutil: a pinned binary wheel (abi3: one wheel for every CPython >= 3.6).
if [ -z "$PSUTIL_WHEEL" ]; then
  "$PYTHON_BUILD" -m pip download "psutil==$PSUTIL_VERSION" --no-deps --only-binary=:all: \
    --platform "$WHEEL_PLATFORM" --implementation cp --python-version 3.12 \
    -d "$WORK/wheels" -q
  PSUTIL_WHEEL="$(ls "$WORK"/wheels/psutil-*.whl)"
fi
# A wheel is a zip: extracting it is a complete install for a library without scripts.
"$PYTHON_BUILD" -m zipfile -e "$PSUTIL_WHEEL" "$STAGE/payload/lib"

# 2. The agent package itself (source only, no tests, no caches).
cp -R "$AGENT_DIR/sentra_agent" "$STAGE/payload/lib/sentra_agent"
find "$STAGE/payload/lib" -name '__pycache__' -type d -prune -exec rm -rf {} +
find "$STAGE/payload/lib" -name '*.pyc' -delete

# 3. Installer, service and docs.
install_lf 0755 "$HERE/install-sentra-agent.sh" "$STAGE/install-sentra-agent.sh"
install_lf 0755 "$HERE/uninstall-sentra-agent.sh" "$STAGE/uninstall-sentra-agent.sh"
install_lf 0644 "$HERE/sentra-agent.service" "$STAGE/sentra-agent.service"
# Fase 6E.7: helper de aislamiento opcional (no se habilita al instalar).
install_lf 0644 "$HERE/sentra-isolation.service" "$STAGE/sentra-isolation.service"
install_lf 0644 "$HERE/isolation.toml.example" "$STAGE/isolation.toml.example"
# Fase 7G.3: helper de control de red opcional (tampoco se habilita al instalar).
install_lf 0644 "$HERE/sentra-netcontrol.service" "$STAGE/sentra-netcontrol.service"
install_lf 0644 "$HERE/netcontrol.toml.example" "$STAGE/netcontrol.toml.example"
install -m 0644 "$REPO_DIR/docs/agent-linux-installation.md" "$STAGE/README.md"
printf 'version=%s\narch=%s\npsutil=%s\n' "$VERSION" "$ARCH" "$(basename "$PSUTIL_WHEEL")" \
  > "$STAGE/VERSION"
(cd "$STAGE" && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum \
  > "$WORK/MANIFEST.sha256")
mv "$WORK/MANIFEST.sha256" "$STAGE/MANIFEST.sha256"

normalize() {
  find "$1" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
  chmod -R u+rwX,go+rX,go-w "$1"
}

# 4. Tarball.
normalize "$STAGE"
TARBALL="$OUT_DIR/$NAME.tar.gz"
tar --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner \
  --format=gnu -C "$WORK" -cf - "$NAME" | gzip -n -9 > "$TARBALL"
(cd "$OUT_DIR" && sha256sum "$(basename "$TARBALL")" > "$(basename "$TARBALL").sha256")
echo "built $TARBALL"

# 5. Debian package: same runtime under /opt, unit under /lib/systemd/system, and
#    `sentra-agent-setup` (= the installer in configure mode) to enroll and start.
if [ "$BUILD_DEB" = "1" ] && command -v dpkg-deb >/dev/null 2>&1; then
  DEB="$WORK/deb"
  mkdir -p "$DEB/DEBIAN" "$DEB/opt/sentra-agent/share" "$DEB/opt/sentra-agent/bin" \
    "$DEB/lib/systemd/system" "$DEB/usr/sbin" "$DEB/usr/share/doc/sentra-agent"
  cp -R "$STAGE/payload/lib" "$DEB/opt/sentra-agent/lib"
  install_lf 0755 "$STAGE/install-sentra-agent.sh" "$DEB/opt/sentra-agent/share/install-sentra-agent.sh"
  install_lf 0755 "$STAGE/uninstall-sentra-agent.sh" \
    "$DEB/opt/sentra-agent/share/uninstall-sentra-agent.sh"
  install -m 0644 "$STAGE/VERSION" "$DEB/opt/sentra-agent/VERSION"
  install_lf 0644 "$HERE/sentra-agent.service" "$DEB/lib/systemd/system/sentra-agent.service"
  install_lf 0644 "$HERE/sentra-isolation.service" \
    "$DEB/lib/systemd/system/sentra-isolation.service"
  install_lf 0644 "$HERE/isolation.toml.example" "$DEB/opt/sentra-agent/share/isolation.toml.example"
  # Decision de Jesus (2026-12-03): sentra-netcontrol es opcional. La unidad se deja como
  # plantilla en share/ y el administrador la copia a /etc/systemd/system solo si la elige
  # expresamente; el paquete nunca la registra en systemd.
  install_lf 0644 "$HERE/sentra-netcontrol.service" \
    "$DEB/opt/sentra-agent/share/sentra-netcontrol.service"
  install_lf 0644 "$HERE/netcontrol.toml.example" \
    "$DEB/opt/sentra-agent/share/netcontrol.toml.example"
  install -m 0644 "$STAGE/README.md" "$DEB/usr/share/doc/sentra-agent/README.md"
  install_lf 0755 "$HERE/debian/sentra-agent-setup" "$DEB/usr/sbin/sentra-agent-setup"
  for script in preinst postinst prerm postrm; do
    install_lf 0755 "$HERE/debian/$script" "$DEB/DEBIAN/$script"
  done
  tr -d '\r' < "$HERE/debian/control.in" | sed -e "s/@VERSION@/$VERSION/" -e "s/@ARCH@/$DEB_ARCH/" \
    -e "s/@SIZE@/$(du -sk "$DEB/opt" | cut -f1)/" > "$DEB/DEBIAN/control"
  chmod 0644 "$DEB/DEBIAN/control"
  normalize "$DEB"
  DEB_FILE="$OUT_DIR/sentra-agent_${VERSION}_${DEB_ARCH}.deb"
  dpkg-deb --root-owner-group -Zxz --build "$DEB" "$DEB_FILE" >/dev/null
  (cd "$OUT_DIR" && sha256sum "$(basename "$DEB_FILE")" > "$(basename "$DEB_FILE").sha256")
  echo "built $DEB_FILE"
fi
