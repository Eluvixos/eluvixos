#!/usr/bin/env bash
# D-H1: the GRUB A/B slot script ships in two places and they must stay
# byte-identical — the live image reads /etc/grub.d/40_axonwall_ab and the
# installer copies /usr/lib/eluvixos/40_axonwall_ab onto the installed
# system (see finish-install.d/10axonwall-ab-setup). A silent divergence
# means a box that boots one slot policy live and a different one after
# install. Fail the build if they differ; fix by copying one over the
# other and committing both.
set -euo pipefail

CHROOT_COPY='packaging/iso/config/includes.chroot/etc/grub.d/40_axonwall_ab'
INSTALLER_COPY='packaging/iso/config/includes.installer/usr/lib/eluvixos/40_axonwall_ab'

for f in "$CHROOT_COPY" "$INSTALLER_COPY"; do
  if [ ! -f "$f" ]; then
    echo "ERROR: missing 40_axonwall_ab copy: $f" >&2
    exit 1
  fi
done

if ! cmp -s "$CHROOT_COPY" "$INSTALLER_COPY"; then
  echo 'ERROR: 40_axonwall_ab copies have diverged:' >&2
  echo "  $CHROOT_COPY" >&2
  echo "  $INSTALLER_COPY" >&2
  echo 'Fix by copying one over the other and committing both.' >&2
  diff "$CHROOT_COPY" "$INSTALLER_COPY" | head -20 >&2 || true
  exit 1
fi

echo "OK: 40_axonwall_ab copies are identical ($(sha256sum "$CHROOT_COPY" | awk '{print $1}'))"
