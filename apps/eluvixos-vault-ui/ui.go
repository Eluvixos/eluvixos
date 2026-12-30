package main

import (
	"fmt"
	"html"
	"net/http"
	"strings"
)

func (s *VaultUIServer) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not found"})
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(glassConsoleHTML))
}

func renderAttestationHTML(rep AttestationReport) string {
	snap := rep.Snapshot
	statusBadge := `<span class="badge ok">COMPLIANT · 3-LAYER WORM VERIFIED</span>`
	if !rep.Compliant {
		statusBadge = `<span class="badge warn">ATTENTION REQUIRED</span>`
	}
	var issuesHTML string
	if len(rep.ComplianceIssues) > 0 {
		var items strings.Builder
		for _, iss := range rep.ComplianceIssues {
			items.WriteString("<li>" + html.EscapeString(iss) + "</li>")
		}
		issuesHTML = `<div class="box warn"><strong>Findings:</strong><ul>` + items.String() + `</ul></div>`
	}

	pbsStatus := "Disabled (TCP :8007 closed in inet vault_filter pbs_ports)"
	if snap.EmbeddedPbs.Enabled {
		pbsStatus = fmt.Sprintf("Enabled · Datastore '%s' · Append-Only %s (Reachable: %v)",
			html.EscapeString(snap.EmbeddedPbs.Datastore),
			html.EscapeString(snap.EmbeddedPbs.AuthID),
			snap.EmbeddedPbs.Reachable,
		)
	}
	pbsS3 := "Not configured (single WORM S3 bucket topology)"
	if snap.PbsS3Bucket != nil {
		pbsS3 = fmt.Sprintf("Bucket '%s' (Unversioned PBS 4.2+ GC target · 403 isolated from WORM bucket)",
			html.EscapeString(snap.PbsS3Bucket.Name))
	}

	return fmt.Sprintf(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Eluvix Permafrost WORM Compliance Attestation — %s</title>
<style>
  body{font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;background:#070b11;color:#e2e8f0;margin:0;padding:32px;line-height:1.5}
  .wrap{max-width:920px;margin:0 auto;background:#0d141f;border:1px solid #1e293b;border-radius:10px;padding:28px}
  h1{font-size:20px;margin:0 0 6px;color:#f8fafc;letter-spacing:.04em;text-transform:uppercase}
  h2{font-size:13px;margin:24px 0 10px;color:#38bdf8;letter-spacing:.08em;text-transform:uppercase;border-bottom:1px solid #1e293b;padding-bottom:6px}
  .sub{font-size:12px;color:#94a3b8;margin-bottom:18px}
  .badge{display:inline-block;padding:4px 10px;border-radius:4px;font-size:11px;font-weight:700}
  .badge.ok{background:#064e3b;color:#6ee7b7;border:1px solid #059669}
  .badge.warn{background:#78350f;color:#fcd34d;border:1px solid #d97706}
  table{width:100%%;border-collapse:collapse;font-size:12px}
  td{padding:7px 10px;border-bottom:1px solid #1e293b;vertical-align:top}
  td.k{width:34%%;color:#94a3b8}
  td.v{color:#f1f5f9;word-break:break-all}
  .box{padding:12px;border-radius:6px;margin:14px 0;font-size:12px}
  .box.warn{background:#451a03;border:1px solid #b45309;color:#fde68a}
  .hash{margin-top:22px;padding:12px;background:#020617;border:1px solid #334155;border-radius:6px;font-size:11px;color:#94a3b8}
  @media print{body{background:#fff;color:#0f172a;padding:0}.wrap{background:#fff;border:1px solid #cbd5e1}h1,td.v{color:#0f172a}h2{color:#0369a1}td.k,.sub,.hash{color:#475569}.hash{background:#f8fafc}}
</style>
</head>
<body>
<div class="wrap">
  <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:16px;flex-wrap:wrap">
    <div>
      <h1>Eluvix Permafrost · WORM Compliance Attestation</h1>
      <div class="sub">Spec 007 Immutable Backup Appliance · Schema %s</div>
    </div>
    <div>%s</div>
  </div>
  %s
  <h2>1. Appliance Identity &amp; Cryptographic Anchors</h2>
  <table>
    <tr><td class="k">Hostname</td><td class="v">%s</td></tr>
    <tr><td class="k">Edition / Version</td><td class="v">%s · v%s</td></tr>
    <tr><td class="k">Attested At (UTC)</td><td class="v">%s</td></tr>
    <tr><td class="k">Provisioned Stamp</td><td class="v">%s</td></tr>
    <tr><td class="k">Day-0 Credential Seal</td><td class="v">Sealed=%v %s</td></tr>
    <tr><td class="k">TLS Leaf SHA-256</td><td class="v">%s</td></tr>
    <tr><td class="k">Appliance CA SHA-256</td><td class="v">%s</td></tr>
  </table>

  <h2>2. Layer 1 — S3 Object Lock (:8333)</h2>
  <table>
    <tr><td class="k">S3 Endpoint</td><td class="v">%s (Reachable: %v)</td></tr>
    <tr><td class="k">Primary WORM Bucket</td><td class="v">%s (ObjectLockEnabled=%v)</td></tr>
    <tr><td class="k">Default Retention</td><td class="v">%s · %d days (Monotonic Ratchet Enforced)</td></tr>
    <tr><td class="k">Visible Objects / Bytes</td><td class="v">%d objects · %d bytes</td></tr>
    <tr><td class="k">Stateless PBS 4.2+ S3 Bucket</td><td class="v">%s</td></tr>
  </table>

  <h2>3. Layer 2 &amp; 3 — Embedded PBS (:8007) &amp; Kernel ZFS Holds</h2>
  <table>
    <tr><td class="k">Embedded PBS (:8007)</td><td class="v">%s</td></tr>
    <tr><td class="k">OpenZFS WORM Pool / Tag</td><td class="v">%s · hold tag '%s' (Pool Present: %v)</td></tr>
    <tr><td class="k">Held ZFS Snapshots</td><td class="v">%d held (%s)</td></tr>
    <tr><td class="k">Management Subnets (:22, :8443)</td><td class="v">%s</td></tr>
    <tr><td class="k">Ingest Subnets (:8333, :8007)</td><td class="v">%s</td></tr>
    <tr><td class="k">Structural Safeguards</td><td class="v">Writer DeleteObjectVersion=DENIED · Filer HTTP=DISABLED · Zero-Secret UI=ENFORCED</td></tr>
  </table>

  <div class="hash">
    <strong>Canonical Report SHA-256 Digest:</strong> %s
  </div>
</div>
</body>
</html>`,
		html.EscapeString(snap.Hostname),
		html.EscapeString(rep.SchemaVersion),
		statusBadge,
		issuesHTML,
		html.EscapeString(snap.Hostname),
		html.EscapeString(snap.Edition),
		html.EscapeString(snap.Version),
		html.EscapeString(rep.AttestedAt),
		html.EscapeString(snap.ProvisionedAt),
		snap.Day0Sealed,
		html.EscapeString(snap.Day0SealedAt),
		html.EscapeString(snap.TLSLeafSHA256),
		html.EscapeString(snap.TLSCASHA256),
		html.EscapeString(snap.S3Endpoint),
		snap.S3EndpointUp,
		html.EscapeString(snap.WormBucket.Name),
		snap.WormBucket.ObjectLockEnabled,
		html.EscapeString(snap.WormBucket.RetentionMode),
		snap.WormBucket.RetentionDays,
		snap.WormBucket.VisibleObjects,
		snap.WormBucket.VisibleBytes,
		pbsS3,
		pbsStatus,
		html.EscapeString(snap.ZfsWorm.PoolName),
		html.EscapeString(snap.ZfsWorm.HoldTag),
		snap.ZfsWorm.PoolPresent,
		snap.ZfsWorm.HeldSnapshots,
		html.EscapeString(snap.ZfsWorm.Summary),
		html.EscapeString(strings.Join(snap.NetworkPlanes.MgmtSubnets, ", ")),
		html.EscapeString(strings.Join(snap.NetworkPlanes.IngestSubnets, ", ")),
		html.EscapeString(rep.AttestationSHA256),
	)
}

const glassConsoleHTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Eluvix Permafrost · Immutable Vault Glass Console</title>
<style>
  :root {
    --bg: #050911;
    --panel: rgba(13, 21, 34, 0.86);
    --panel-alt: #0b1220;
    --border: #1e293b;
    --cyan: #38bdf8;
    --emerald: #34d399;
    --amber: #fbbf24;
    --rose: #fb7185;
    --text: #f1f5f9;
    --muted: #94a3b8;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    background: radial-gradient(circle at 18% 0%, rgba(56,189,248,0.11), transparent 42%), var(--bg);
    color: var(--text);
    font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
    min-height: 100vh;
  }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }
  header {
    border-bottom: 1px solid var(--border);
    background: rgba(5, 9, 17, 0.9);
    padding: 14px 24px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
    flex-wrap: wrap;
  }
  .brand { display: flex; align-items: center; gap: 12px; }
  .seal {
    width: 34px; height: 34px; border-radius: 8px;
    border: 1px solid rgba(56,189,248,0.45);
    background: linear-gradient(135deg, rgba(56,189,248,0.18), rgba(16,185,129,0.12));
    display: grid; place-items: center; color: var(--cyan); font-weight: 800;
  }
  .eyebrow { font-size: 11px; letter-spacing: 0.14em; text-transform: uppercase; color: var(--cyan); }
  .title { font-size: 16px; font-weight: 700; letter-spacing: 0.02em; }
  main { max-width: 1240px; margin: 0 auto; padding: 24px; }
  .card {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 18px;
    margin-bottom: 18px;
  }
  .grid-4 { display: grid; grid-template-columns: repeat(auto-fit, minmax(245px, 1fr)); gap: 14px; margin-bottom: 18px; }
  .grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(360px, 1fr)); gap: 16px; }
  .k { font-size: 11px; text-transform: uppercase; letter-spacing: 0.1em; color: var(--muted); }
  .v-lg { font-size: 22px; font-weight: 700; margin: 6px 0 4px; }
  .sub { font-size: 12px; color: var(--muted); line-height: 1.45; }
  .pill {
    display: inline-flex; align-items: center; gap: 6px;
    padding: 3px 9px; border-radius: 999px; font-size: 11px; font-weight: 600;
    border: 1px solid var(--border); background: var(--panel-alt);
  }
  .pill.ok { color: var(--emerald); border-color: rgba(52,211,153,0.35); background: rgba(6,78,59,0.35); }
  .pill.warn { color: var(--amber); border-color: rgba(251,191,36,0.35); background: rgba(120,53,15,0.35); }
  .pill.bad { color: var(--rose); border-color: rgba(251,113,133,0.35); background: rgba(136,19,55,0.35); }
  button, .btn {
    cursor: pointer; border-radius: 8px; padding: 8px 13px; font-size: 12px; font-weight: 600;
    border: 1px solid var(--border); background: #132033; color: var(--text); text-decoration: none;
    display: inline-flex; align-items: center; gap: 6px;
  }
  button:hover, .btn:hover { border-color: var(--cyan); }
  button.primary { background: #0284c7; border-color: #38bdf8; color: #fff; }
  button.danger { background: rgba(159,18,57,0.5); border-color: rgba(251,113,133,0.5); color: #fecdd3; }
  input[type="password"], input[type="number"] {
    background: #020617; border: 1px solid var(--border); color: var(--text);
    padding: 8px 11px; border-radius: 8px; font-size: 13px;
  }
  pre {
    background: #020617; border: 1px solid var(--border); border-radius: 8px;
    padding: 12px; font-size: 12px; overflow-x: auto; color: #bae6fd; margin: 10px 0 0;
  }
  .tabs { display: flex; gap: 6px; flex-wrap: wrap; margin-top: 10px; }
  .tabs button.active { border-color: var(--cyan); color: var(--cyan); background: rgba(56,189,248,0.12); }
  .banner { padding: 10px 14px; border-radius: 8px; font-size: 12px; margin-bottom: 14px; display: none; }
  .banner.err { display: block; background: rgba(136,19,55,0.45); border: 1px solid var(--rose); color: #fecdd3; }
  .banner.ok { display: block; background: rgba(6,78,59,0.45); border: 1px solid var(--emerald); color: #a7f3d0; }
  .login-box { max-width: 440px; margin: 64px auto; }
  .hidden { display: none !important; }
  .kv-row { display: flex; justify-content: space-between; padding: 6px 0; border-bottom: 1px solid rgba(30,41,59,0.65); font-size: 12px; gap: 12px; }
  .kv-row:last-child { border-bottom: 0; }
</style>
</head>
<body>
<header>
  <div class="brand">
    <div class="seal mono">PF</div>
    <div>
      <div class="eyebrow mono">Eluvix Permafrost · Spec 007 Glass Console</div>
      <div class="title">Immutable WORM Backup Appliance <span class="mono" style="font-size:12px;color:var(--muted)" id="hdrHost">(:8443)</span></div>
    </div>
  </div>
  <div style="display:flex;gap:8px;align-items:center" id="hdrActions" class="hidden">
    <span class="pill ok mono">ZERO-SECRET UI · NO DELETE PATH</span>
    <button id="btnRefresh" type="button">Refresh</button>
    <button id="btnLogout" type="button">Lock</button>
  </div>
</header>

<main>
  <div id="msgBanner" class="banner"></div>

  <section id="loginView" class="card login-box hidden">
    <div class="eyebrow mono" style="margin-bottom:6px" id="loginEyebrow">Operator Authentication</div>
    <div style="font-size:18px;font-weight:700;margin-bottom:8px" id="loginTitle">Unlock Permafrost Glass Console</div>
    <p class="sub" style="margin-top:0" id="loginDesc">
      Sign in with the appliance initial administrator password (<span class="mono">/etc/eluvixos/initial-admin-password</span>)
      or <span class="mono">VAULT_UI_OPERATOR_TOKEN</span> from <span class="mono">/etc/eluvixos/vault-operator.env</span>.
    </p>
    <form id="loginForm" style="display:flex;flex-direction:column;gap:10px;margin-top:14px">
      <input id="loginSecret" type="password" placeholder="Operator password or token" autocomplete="current-password" required>
      <button class="primary" type="submit" style="justify-content:center">Unlock Glass Console</button>
    </form>
  </section>

  <section id="baasLoginView" class="card login-box hidden">
    <div class="eyebrow mono" style="margin-bottom:6px">FreeIPA Single Sign-On</div>
    <div style="font-size:18px;font-weight:700;margin-bottom:8px">Sign in to Permafrost BaaS</div>
    <p class="sub" style="margin-top:0">
      Authenticate with your <strong>Kaus FreeIPA</strong> directory credentials. Billing, credits, and invoices are managed in <a href="https://portal.billama.net" target="_blank" rel="noopener" style="color:var(--cyan)" id="baasLoginBillingLink">Billama</a>.
    </p>
    <form id="baasLoginForm" style="display:flex;flex-direction:column;gap:10px;margin-top:14px">
      <input id="baasUser" type="text" placeholder="FreeIPA username (uid)" autocomplete="username" required style="background:#020617;border:1px solid var(--border);color:var(--text);padding:8px 11px;border-radius:8px;font-size:13px">
      <input id="baasPass" type="password" placeholder="Password" autocomplete="current-password" required>
      <button class="primary" type="submit" style="justify-content:center">Sign in with FreeIPA</button>
    </form>
  </section>

  <section id="baasDashboardView" class="hidden">
    <div class="grid-4">
      <div class="card" style="margin:0">
        <div class="k mono">Tenant WORM Bucket</div>
        <div class="v-lg mono" id="bCardMode">—</div>
        <div class="sub" id="bCardBucketSub">—</div>
      </div>
      <div class="card" style="margin:0">
        <div class="k mono">Storage Quota &amp; Usage</div>
        <div class="v-lg mono" id="bCardQuota">—</div>
        <div class="sub" id="bCardQuotaSub">—</div>
      </div>
      <div class="card" style="margin:0">
        <div class="k mono">Plan &amp; Billama Billing</div>
        <div class="v-lg mono" id="bCardPlan">—</div>
        <div class="sub" id="bCardBillSub">—</div>
      </div>
      <div class="card" style="margin:0">
        <div class="k mono">Credential Seal &amp; Identity</div>
        <div class="v-lg mono" id="bCardSeal">—</div>
        <div class="sub" id="bCardUserSub">—</div>
      </div>
    </div>

    <div class="card">
      <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap">
        <div>
          <div class="eyebrow mono">Billama Metered Plans</div>
          <div style="font-size:15px;font-weight:700;margin-top:2px">Provision or Upgrade Your Sovereign WORM Vault</div>
        </div>
        <a class="btn" id="btnBillamaPortal" href="https://portal.billama.net" target="_blank" rel="noopener">Manage Billing in Billama ↗</a>
      </div>
      <div id="baasPlanGrid" class="grid-4" style="margin-top:14px;margin-bottom:0"></div>
    </div>

    <div class="grid-2" id="baasOpsGrid">
      <div class="card">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap">
          <div>
            <div class="eyebrow mono">Monotonic WORM Ratchet</div>
            <div style="font-size:15px;font-weight:700;margin-top:2px">Retention Floor</div>
          </div>
          <span class="pill ok mono" id="bCurDaysPill">—</span>
        </div>
        <p class="sub">Retention increases are strictly one-way within your plan maximum. Decreases return HTTP 409.</p>
        <form id="bRatchetForm" style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-top:10px">
          <input id="bRatchetDays" type="number" min="30" max="3650" required style="width:130px" class="mono">
          <button type="submit" class="primary">Ratchet Upward</button>
        </form>
        <div style="margin-top:16px;padding-top:12px;border-top:1px solid var(--border);display:flex;gap:8px;flex-wrap:wrap">
          <a class="btn" href="/api/v1/baas/attestation?download=1" target="_blank" rel="noopener">JSON Attestation</a>
          <a class="btn" href="/api/v1/baas/attestation?format=html&amp;download=1" target="_blank" rel="noopener">Printable HTML Report</a>
        </div>
      </div>

      <div class="card">
        <div class="eyebrow mono">S3 Credentials Lifecycle</div>
        <div style="font-size:15px;font-weight:700;margin:2px 0 8px">Access Key &amp; One-Time Secret</div>
        <div class="kv-row"><span class="sub">Endpoint</span><span class="mono" id="bKvEndpoint">—</span></div>
        <div class="kv-row"><span class="sub">WORM Bucket</span><span class="mono" id="bKvBucket">—</span></div>
        <div class="kv-row"><span class="sub">PBS 4.2+ GC Bucket</span><span class="mono" id="bKvPbsBucket">—</span></div>
        <div class="kv-row"><span class="sub">Access Key ID</span><span class="mono" id="bKvAK">—</span></div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:12px">
          <button type="button" id="bBtnSeal" class="danger hidden">Seal &amp; Zero Secret Key</button>
          <button type="button" id="bBtnRotate">Rotate S3 Credentials</button>
        </div>
      </div>
    </div>

    <div class="card hidden" id="baasSnippetsCard">
      <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap">
        <div>
          <div class="eyebrow mono">Client Onboarding</div>
          <div style="font-size:15px;font-weight:700;margin-top:2px">Ready-to-Paste Backup Snippets</div>
        </div>
        <button type="button" id="bBtnCopySnippet">Copy Active Snippet</button>
      </div>
      <div class="tabs" id="bSnippetTabs">
        <button type="button" data-btab="proxmox_ve" class="active">Proxmox VE / PBS</button>
        <button type="button" data-btab="truenas">TrueNAS Cloud Sync</button>
        <button type="button" data-btab="veeam">Veeam v12+</button>
        <button type="button" data-btab="kopia_restic">Kopia / Restic</button>
        <button type="button" data-btab="velero_k8s">Velero K8s</button>
      </div>
      <pre id="bSnippetBox" class="mono"></pre>
    </div>
  </section>

  <section id="dashboardView" class="hidden">
    <div class="grid-4">
      <div class="card" style="margin:0">
        <div class="k mono">Layer 1 · S3 Object Lock (:8333)</div>
        <div class="v-lg mono" id="cardS3Mode">—</div>
        <div class="sub" id="cardS3Sub">—</div>
      </div>
      <div class="card" style="margin:0">
        <div class="k mono">Layer 2 · Embedded PBS (:8007)</div>
        <div class="v-lg mono" id="cardPbsMode">—</div>
        <div class="sub" id="cardPbsSub">—</div>
      </div>
      <div class="card" style="margin:0">
        <div class="k mono">Layer 3 · Kernel ZFS Holds</div>
        <div class="v-lg mono" id="cardZfsCount">—</div>
        <div class="sub" id="cardZfsSub">—</div>
      </div>
      <div class="card" style="margin:0">
        <div class="k mono">Vault Capacity &amp; Day-0 Seal</div>
        <div class="v-lg mono" id="cardDiskUsed">—</div>
        <div class="sub" id="cardSealSub">—</div>
      </div>
    </div>

    <div class="grid-2">
      <div class="card">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap">
          <div>
            <div class="eyebrow mono">Monotonic WORM Ratchet</div>
            <div style="font-size:15px;font-weight:700;margin-top:2px">Default COMPLIANCE Retention Floor</div>
          </div>
          <span class="pill ok mono" id="curDaysPill">30d</span>
        </div>
        <p class="sub">
          Retention increases are strictly one-way (<span class="mono">new_days &gt; current_days</span>, max 3650d).
          Decreases, bucket deletion, version deletion, and <span class="mono">zfs release</span> are structurally absent from this daemon.
        </p>
        <form id="ratchetForm" style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-top:10px">
          <input id="ratchetDays" type="number" min="2" max="3650" required style="width:130px" class="mono">
          <button type="submit" class="primary">Ratchet Retention Upward</button>
        </form>

        <div style="margin-top:18px;padding-top:14px;border-top:1px solid var(--border)">
          <div class="eyebrow mono" style="margin-bottom:6px">Compliance &amp; Audit Evidence</div>
          <div style="display:flex;gap:8px;flex-wrap:wrap">
            <a class="btn" href="/api/v1/vault/attestation?download=1" target="_blank" rel="noopener">Download JSON Attestation</a>
            <a class="btn" href="/api/v1/vault/attestation?format=html&amp;download=1" target="_blank" rel="noopener">Download Printable HTML Report</a>
          </div>
        </div>
      </div>

      <div class="card">
        <div class="eyebrow mono">Network &amp; Cryptographic Posture</div>
        <div style="font-size:15px;font-weight:700;margin:2px 0 10px">Plane Segmentation &amp; TLS Pin</div>
        <div class="kv-row"><span class="sub">Management (:22, :8443)</span><span class="mono" id="kvMgmt">—</span></div>
        <div class="kv-row"><span class="sub">Backup Ingest (:8333, :8007)</span><span class="mono" id="kvIngest">—</span></div>
        <div class="kv-row"><span class="sub">SeaweedFS Filer (:8888)</span><span class="pill ok mono">HTTP DISABLED</span></div>
        <div class="kv-row"><span class="sub">PBS 4.2+ S3 Chunk Bucket</span><span class="mono" id="kvPbsBucket">—</span></div>
        <div class="kv-row"><span class="sub">TLS Leaf SHA-256</span><span class="mono" style="font-size:11px;word-break:break-all;text-align:right" id="kvTlsFpr">—</span></div>
      </div>
    </div>

    <div class="card" id="day0Card">
      <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap">
        <div>
          <div class="eyebrow mono">Day-0 Seal-Once Client Onboarding</div>
          <div style="font-size:15px;font-weight:700;margin-top:2px" id="day0Title">Client Bootstrap Snippets</div>
        </div>
        <div id="day0Actions" class="hidden">
          <button type="button" id="btnCopySnippet">Copy Active Snippet</button>
          <button type="button" id="btnSealDay0" class="danger">Seal &amp; Zero Day-0 Credentials</button>
        </div>
      </div>
      <p class="sub" id="day0Desc">Loading Day-0 seal state...</p>
      <div id="day0TabsWrap" class="hidden">
        <div class="tabs">
          <button type="button" data-tab="proxmox_ve" class="active">Proxmox VE</button>
          <button type="button" data-tab="truenas">TrueNAS Cloud Sync</button>
          <button type="button" data-tab="veeam">Veeam v12+ S3</button>
          <button type="button" data-tab="kopia_restic">Kopia / Restic</button>
          <button type="button" data-tab="eluvixos_fleet">EluvixOS Fleet Central</button>
        </div>
        <pre id="snippetBox" class="mono"></pre>
      </div>
    </div>
  </section>
</main>

<script>
(function() {
  let snippets = {};
  let activeTab = 'proxmox_ve';

  function showMsg(text, ok) {
    const el = document.getElementById('msgBanner');
    el.textContent = text;
    el.className = 'banner ' + (ok ? 'ok' : 'err');
  }
  function clearMsg() {
    const el = document.getElementById('msgBanner');
    el.className = 'banner';
    el.textContent = '';
  }
  function fmtBytes(n) {
    if (!n || n <= 0) return '0 B';
    const units = ['B','KiB','MiB','GiB','TiB'];
    let i = 0, val = n;
    while (val >= 1024 && i < units.length - 1) { val /= 1024; i++; }
    return val.toFixed(i === 0 ? 0 : 1) + ' ' + units[i];
  }

  async function api(path, opts) {
    const res = await fetch(path, Object.assign({ credentials: 'same-origin' }, opts || {}));
    const data = await res.json().catch(() => ({}));
    return { status: res.status, ok: res.ok, data: data };
  }

  async function loadDashboard() {
    const st = await api('/api/v1/vault/status');
    if (st.status === 401) {
      document.getElementById('loginView').classList.remove('hidden');
      document.getElementById('dashboardView').classList.add('hidden');
      document.getElementById('hdrActions').classList.add('hidden');
      return;
    }
    document.getElementById('loginView').classList.add('hidden');
    document.getElementById('dashboardView').classList.remove('hidden');
    document.getElementById('hdrActions').classList.remove('hidden');

    const d = st.data;
    document.getElementById('hdrHost').textContent = '(' + (d.hostname || 'vault') + ' · v' + (d.version || '') + ')';
    document.getElementById('cardS3Mode').textContent = (d.wormBucket.retentionMode || 'COMPLIANCE') + ' · ' + d.wormBucket.retentionDays + 'd';
    document.getElementById('cardS3Sub').textContent =
      'Bucket "' + d.wormBucket.name + '" · ' + (d.s3EndpointUp ? 'UP' : 'DOWN') +
      ' · ' + d.wormBucket.visibleObjects + ' visible obj (' + fmtBytes(d.wormBucket.visibleBytes) + ')';

    if (d.embeddedPbs && d.embeddedPbs.enabled) {
      document.getElementById('cardPbsMode').textContent = 'ENABLED · :' + d.embeddedPbs.port;
      document.getElementById('cardPbsSub').textContent =
        'Datastore "' + (d.embeddedPbs.datastore || 'vault') + '" · Append-only ' + (d.embeddedPbs.authId || 'pve-writer@pbs!ingest');
    } else {
      document.getElementById('cardPbsMode').textContent = 'CLOSED (:8007)';
      document.getElementById('cardPbsSub').textContent = 'Enable on-demand via axonwall-vault-pbs --install-packages';
    }

    document.getElementById('cardZfsCount').textContent = (d.zfsWorm.heldSnapshots || 0) + ' Held Snaps';
    document.getElementById('cardZfsSub').textContent =
      'Pool "' + d.zfsWorm.poolName + '" · tag ' + d.zfsWorm.holdTag;

    if (d.storage && d.storage.totalBytes > 0) {
      document.getElementById('cardDiskUsed').textContent =
        fmtBytes(d.storage.usedBytes) + ' / ' + fmtBytes(d.storage.totalBytes);
    } else {
      document.getElementById('cardDiskUsed').textContent = 'Ready';
    }
    document.getElementById('cardSealSub').textContent = d.day0Sealed
      ? 'Day-0 Credentials SEALED (' + (d.day0SealedAt || 'zeroed') + ')'
      : 'Day-0 Onboarding UNSEALED — seal after pairing clients';

    document.getElementById('curDaysPill').textContent = 'Current: ' + d.wormBucket.retentionDays + 'd';
    const rInput = document.getElementById('ratchetDays');
    rInput.min = String(d.wormBucket.retentionDays + 1);
    if (!rInput.value || Number(rInput.value) <= d.wormBucket.retentionDays) {
      rInput.value = String(Math.min(3650, d.wormBucket.retentionDays + 30));
    }

    document.getElementById('kvMgmt').textContent = (d.networkPlanes.mgmtSubnets || []).join(', ');
    document.getElementById('kvIngest').textContent = (d.networkPlanes.ingestSubnets || []).join(', ');
    document.getElementById('kvPbsBucket').textContent = d.pbsS3Bucket ? (d.pbsS3Bucket.name + ' (403 isolated)') : 'None';
    document.getElementById('kvTlsFpr').textContent = d.tlsLeafSha256 || '—';

    const b = await api('/api/v1/vault/day0-bootstrap');
    if (b.ok && !b.data.sealed && b.data.snippets) {
      snippets = b.data.snippets;
      document.getElementById('day0Actions').classList.remove('hidden');
      document.getElementById('day0TabsWrap').classList.remove('hidden');
      document.getElementById('day0Desc').textContent =
        'Copy your append-only backup writer snippets below, then click "Seal & Zero Day-0 Credentials" to permanently scrub writer secrets from :8443.';
      document.getElementById('snippetBox').textContent = snippets[activeTab] || '';
    } else {
      snippets = {};
      document.getElementById('day0Actions').classList.add('hidden');
      document.getElementById('day0TabsWrap').classList.add('hidden');
      document.getElementById('day0Desc').textContent =
        'Day-0 client credentials have been permanently zeroed and unlinked from /var/lib/eluvixos/vault. No secret keys exist in this UI daemon\'s readable filesystem.';
    }
  }

  document.getElementById('loginForm').addEventListener('submit', async function(e) {
    e.preventDefault();
    clearMsg();
    const secret = document.getElementById('loginSecret').value;
    const r = await api('/api/v1/vault/session', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Permafrost-Request': '1' },
      body: JSON.stringify({ secret: secret })
    });
    if (!r.ok) {
      showMsg(r.data.error || 'Authentication failed', false);
      return;
    }
    document.getElementById('loginSecret').value = '';
    await loadDashboard();
  });

  let appMode = 'onprem';
  let baasPlans = [];
  let baasSnippets = {};
  let activeBaaSTab = 'proxmox_ve';

  async function initModeAndLoad() {
    const m = await api('/api/v1/vault/mode');
    if (m.ok && m.data && m.data.mode === 'baas') {
      appMode = 'baas';
      baasPlans = m.data.plans || [];
      const bUrl = m.data.billamaPortalUrl || 'https://portal.billama.net';
      document.getElementById('baasLoginBillingLink').href = bUrl;
      document.getElementById('btnBillamaPortal').href = bUrl;
      document.getElementById('hdrHost').textContent = '(permafrost.eluvix.com · BaaS)';
      await loadBaaSDashboard();
      return;
    }
    await loadDashboard();
  }

  function renderPlanCards(curPlanId, provisioned) {
    const grid = document.getElementById('baasPlanGrid');
    grid.innerHTML = '';
    baasPlans.forEach(function(p) {
      const card = document.createElement('div');
      card.className = 'card';
      card.style.margin = '0';
      card.style.borderColor = (p.id === curPlanId) ? 'var(--emerald)' : 'var(--border)';
      const isCur = p.id === curPlanId;
      const btnLabel = isCur ? 'Active / Renew Plan' : (provisioned ? 'Upgrade to ' + p.name : 'Activate ' + p.name);
      card.innerHTML =
        '<div class="k mono">' + p.id.toUpperCase() + ' · ' + p.quotaGiB + ' GiB</div>' +
        '<div class="v-lg mono">$' + p.priceMonthlyUsd + '/mo</div>' +
        '<div class="sub" style="min-height:42px">' + p.description + '</div>' +
        '<button type="button" class="' + (isCur ? '' : 'primary') + '" style="margin-top:10px;width:100%;justify-content:center" data-plan="' + p.id + '">' + btnLabel + '</button>';
      card.querySelector('button').addEventListener('click', async function() {
        clearMsg();
        const r = await api('/api/v1/baas/provision', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-Permafrost-Request': '1' },
          body: JSON.stringify({ planId: p.id, retentionDays: p.minRetentionDays })
        });
        if (!r.ok) {
          showMsg(r.data.error || 'Provisioning failed', false);
          return;
        }
        showMsg('Vault provisioned / updated on ' + p.name + '!', true);
        await loadBaaSDashboard();
      });
      grid.appendChild(card);
    });
  }

  async function loadBaaSDashboard() {
    document.getElementById('loginView').classList.add('hidden');
    document.getElementById('dashboardView').classList.add('hidden');
    const me = await api('/api/v1/baas/me');
    if (me.status === 401) {
      document.getElementById('baasLoginView').classList.remove('hidden');
      document.getElementById('baasDashboardView').classList.add('hidden');
      document.getElementById('hdrActions').classList.add('hidden');
      return;
    }
    document.getElementById('baasLoginView').classList.add('hidden');
    document.getElementById('baasDashboardView').classList.remove('hidden');
    document.getElementById('hdrActions').classList.remove('hidden');

    const d = me.data;
    document.getElementById('bCardUserSub').textContent = (d.uid || '') + (d.email ? ' · ' + d.email : '');
    if (d.provisioned) {
      document.getElementById('bCardMode').textContent = d.retentionMode + ' · ' + d.retentionDays + 'd';
      document.getElementById('bCardBucketSub').textContent = d.bucketName + (d.s3EndpointUp ? ' (UP)' : ' (S3 offline)');
      document.getElementById('bCardQuota').textContent = fmtBytes(d.visibleBytes) + ' / ' + fmtBytes(d.quotaBytes);
      document.getElementById('bCardQuotaSub').textContent = d.visibleObjects + ' visible objects';
      document.getElementById('bCardPlan').textContent = (d.planName || d.planId || 'Active');
      document.getElementById('bCardBillSub').textContent = 'Billama: ' + d.billingStatus + (d.lastBilledPeriod ? ' (' + d.lastBilledPeriod + ')' : '');
      document.getElementById('bCardSeal').textContent = d.credentialsSealed ? 'SEALED' : 'UNSEALED';
      document.getElementById('bCurDaysPill').textContent = 'Current: ' + d.retentionDays + 'd (max ' + d.maxRetentionDays + 'd)';
      const rIn = document.getElementById('bRatchetDays');
      rIn.min = String(d.retentionDays + 1);
      rIn.max = String(d.maxRetentionDays);
      rIn.value = String(Math.min(d.maxRetentionDays, d.retentionDays + 30));
      document.getElementById('bKvEndpoint').textContent = d.publicS3Url || '—';
      document.getElementById('bKvBucket').textContent = d.bucketName || '—';
      document.getElementById('bKvPbsBucket').textContent = d.pbsBucketName || 'Upgrade to Pro/Enterprise';
      document.getElementById('bKvAK').textContent = d.accessKeyId || '—';
      document.getElementById('baasOpsGrid').classList.remove('hidden');
      if (!d.credentialsSealed && d.snippets) {
        baasSnippets = d.snippets;
        document.getElementById('baasSnippetsCard').classList.remove('hidden');
        document.getElementById('bBtnSeal').classList.remove('hidden');
        document.getElementById('bSnippetBox').textContent = baasSnippets[activeBaaSTab] || '';
      } else {
        baasSnippets = {};
        document.getElementById('baasSnippetsCard').classList.add('hidden');
        document.getElementById('bBtnSeal').classList.add('hidden');
      }
    } else {
      document.getElementById('bCardMode').textContent = 'NOT SET UP';
      document.getElementById('bCardBucketSub').textContent = 'Select a plan below to create your WORM bucket';
      document.getElementById('bCardQuota').textContent = '0 B';
      document.getElementById('bCardQuotaSub').textContent = 'No active vault';
      document.getElementById('bCardPlan').textContent = 'Unsubscribed';
      document.getElementById('bCardBillSub').textContent = 'Billed via Billama';
      document.getElementById('bCardSeal').textContent = '—';
      document.getElementById('baasOpsGrid').classList.add('hidden');
      document.getElementById('baasSnippetsCard').classList.add('hidden');
    }
    renderPlanCards(d.planId || '', d.provisioned);
  }

  document.getElementById('baasLoginForm').addEventListener('submit', async function(e) {
    e.preventDefault();
    clearMsg();
    const r = await api('/api/v1/vault/session', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Permafrost-Request': '1' },
      body: JSON.stringify({
        username: document.getElementById('baasUser').value,
        password: document.getElementById('baasPass').value
      })
    });
    if (!r.ok) {
      showMsg(r.data.error || 'FreeIPA login failed', false);
      return;
    }
    document.getElementById('baasPass').value = '';
    await loadBaaSDashboard();
  });

  document.getElementById('bRatchetForm').addEventListener('submit', async function(e) {
    e.preventDefault();
    clearMsg();
    const days = Number(document.getElementById('bRatchetDays').value);
    const r = await api('/api/v1/baas/ratchet-retention', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Permafrost-Request': '1' },
      body: JSON.stringify({ retentionDays: days })
    });
    if (!r.ok) {
      showMsg(r.data.error || 'Ratchet refused', false);
      return;
    }
    showMsg('Retention ratcheted upward to ' + days + ' days.', true);
    await loadBaaSDashboard();
  });

  document.getElementById('bBtnSeal').addEventListener('click', async function() {
    if (!window.confirm('Seal and permanently remove the displayed secret key? You can rotate to a new key later.')) return;
    const r = await api('/api/v1/baas/seal-credentials', { method: 'POST', headers: { 'X-Permafrost-Request': '1' } });
    if (!r.ok) { showMsg(r.data.error || 'Failed to seal credentials', false); return; }
    showMsg('Secret key sealed and removed from portal display.', true);
    await loadBaaSDashboard();
  });

  document.getElementById('bBtnRotate').addEventListener('click', async function() {
    const r = await api('/api/v1/baas/rotate-credentials', { method: 'POST', headers: { 'X-Permafrost-Request': '1' } });
    if (!r.ok) { showMsg(r.data.error || 'Failed to rotate credentials', false); return; }
    showMsg('New S3 credentials minted — copy your snippets then seal.', true);
    await loadBaaSDashboard();
  });

  document.querySelectorAll('[data-btab]').forEach(function(btn) {
    btn.addEventListener('click', function() {
      document.querySelectorAll('[data-btab]').forEach(function(b) { b.classList.remove('active'); });
      btn.classList.add('active');
      activeBaaSTab = btn.getAttribute('data-btab');
      document.getElementById('bSnippetBox').textContent = baasSnippets[activeBaaSTab] || '';
    });
  });

  document.getElementById('bBtnCopySnippet').addEventListener('click', async function() {
    const txt = baasSnippets[activeBaaSTab] || '';
    if (txt && navigator.clipboard) {
      await navigator.clipboard.writeText(txt);
      showMsg('Copied ' + activeBaaSTab + ' snippet.', true);
    }
  });

  document.getElementById('btnRefresh').addEventListener('click', function() { clearMsg(); if (appMode === 'baas') { loadBaaSDashboard(); } else { loadDashboard(); } });
  document.getElementById('btnLogout').addEventListener('click', async function() {
    await api('/api/v1/vault/session', { method: 'DELETE', headers: { 'X-Permafrost-Request': '1' } });
    if (appMode === 'baas') { loadBaaSDashboard(); } else { loadDashboard(); }
  });

  document.getElementById('ratchetForm').addEventListener('submit', async function(e) {
    e.preventDefault();
    clearMsg();
    const days = Number(document.getElementById('ratchetDays').value);
    const r = await api('/api/v1/vault/ratchet-retention', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Permafrost-Request': '1' },
      body: JSON.stringify({ retentionDays: days })
    });
    if (!r.ok) {
      showMsg(r.data.error || 'Retention ratchet refused', false);
      return;
    }
    showMsg(r.data.message || ('Retention ratcheted upward to ' + days + ' days.'), true);
    await loadDashboard();
  });

  document.querySelectorAll('[data-tab]').forEach(function(btn) {
    btn.addEventListener('click', function() {
      document.querySelectorAll('[data-tab]').forEach(function(b) { b.classList.remove('active'); });
      btn.classList.add('active');
      activeTab = btn.getAttribute('data-tab');
      document.getElementById('snippetBox').textContent = snippets[activeTab] || '';
    });
  });

  document.getElementById('btnCopySnippet').addEventListener('click', async function() {
    const txt = snippets[activeTab] || '';
    if (txt && navigator.clipboard) {
      await navigator.clipboard.writeText(txt);
      showMsg('Copied ' + activeTab + ' client snippet to clipboard.', true);
    }
  });

  document.getElementById('btnSealDay0').addEventListener('click', async function() {
    if (!window.confirm('Permanently zero and unlink Day-0 writer credentials from :8443? This action cannot be undone from the web UI.')) return;
    const r = await api('/api/v1/vault/seal-day0', {
      method: 'POST',
      headers: { 'X-Permafrost-Request': '1' }
    });
    if (!r.ok) {
      showMsg(r.data.error || 'Failed to seal Day-0 credentials', false);
      return;
    }
    showMsg(r.data.message, true);
    await loadDashboard();
  });

  initModeAndLoad();
})();
</script>
</body>
</html>
`
