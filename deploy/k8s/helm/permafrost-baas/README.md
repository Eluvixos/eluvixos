# Permafrost BaaS Helm Chart (`permafrost.eluvix.com`)

Deploys the unified `apps/eluvixos-vault-ui` binary in `VAULT_UI_MODE=baas` mode on Kubernetes (`k3s` at `kaus`), backed by:

- **FreeIPA SSO** (`ldap://freeipa.freeipa.svc.cluster.local:389`, `cn=users,cn=accounts,dc=billama,dc=net`)
- **Billama Billing & Metering** (`http://billama.billama.svc.cluster.local:3000`, `https://portal.billama.net`)
- **SeaweedFS S3 Storage** (`http://seaweedfs.storage.svc.cluster.local:8333`)

Create `permafrost-baas-secrets` in the target namespace before enabling strict billing enforcement:

```bash
kubectl -n permafrost create secret generic permafrost-baas-secrets \
  --from-literal=VAULT_BILLAMA_API_KEY='<billama-api-key>' \
  --from-literal=VAULT_S3_ADMIN_ACCESS_KEY='<seaweedfs-access-key>' \
  --from-literal=VAULT_S3_ADMIN_SECRET_KEY='<seaweedfs-secret-key>' \
  --from-literal=VAULT_KEY_PEPPER="$(openssl rand -hex 32)"
```
