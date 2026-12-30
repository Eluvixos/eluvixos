# 1. Eluvixos/eluvixos (Tracks 1, 2 & 3)
git -C /mnt/unreal/git/eluvixos apply --check /tmp/eluvixos_permafrost_vault_control_plane.patch
git -C /mnt/unreal/git/eluvixos apply /tmp/eluvixos_permafrost_vault_control_plane.patch

# 2. Eluvixos/spec (Spec 007 Capabilities 4 & 5)
git -C /mnt/unreal/git/eluvix/spec apply --check /tmp/eluvixos_spec_007_vault_ui_and_hardening.patch
git -C /mnt/unreal/git/eluvix/spec apply /tmp/eluvixos_spec_007_vault_ui_and_hardening.patch

# 3. Eluvixos/eluvix.com (/permafrost/ canonical page + /vault/ alias + nav/OS links)
git -C /mnt/unreal/git/eluvix.com apply --check /tmp/eluvix_com_permafrost_product_page.patch
git -C /mnt/unreal/git/eluvix.com apply /tmp/eluvix_com_permafrost_product_page.patch
