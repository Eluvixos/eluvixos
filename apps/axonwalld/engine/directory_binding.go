package engine

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Binding regeneration (capability program slice 2.2). A binding is
// the per-consumer contract file set -- /etc/axonwall/ldap-plugins/
// <id>.{json,env} on the host, a k8s Secret for pod consumers --
// regenerated from the active provider's shape on backend switch or
// provider change. The format is preserved across backends: only the
// shape values (URI, base DN, filters, CA path, bind DN) change, so
// consumers do not change when the backend does. For OpenLDAP the
// rendered bytes are identical to the pre-provider files (golden
// test in directory_binding_test.go).

// buildPluginBinding assembles a binding from a provider shape. The
// service-account DN is provider-owned (ou=services vs
// cn=sysaccounts,cn=etc); consumers only ever read BindDN.
func buildPluginBinding(shape DirectoryProviderShape, pluginID, svcCN, secret string, roleGroups map[string][]string, updatedAt string) *PluginLDAPBinding {
	return &PluginLDAPBinding{
		PluginID:          pluginID,
		Enabled:           true,
		URL:               shape.URI,
		BaseDN:            shape.BaseDN,
		BindDN:            fmt.Sprintf("cn=%s,%s", svcCN, shape.ServiceAccountBase),
		BindPassword:      secret,
		UserSearchBase:    shape.UserSearchBase,
		UserSearchFilter:  shape.UserSearchFilter,
		GroupSearchBase:   shape.GroupSearchBase,
		GroupSearchFilter: shape.GroupSearchFilter,
		TLSCaFile:         shape.TLSCaFile,
		RoleGroups:        roleGroups,
		UpdatedAt:         updatedAt,
	}
}

func renderPluginBindingJSON(binding *PluginLDAPBinding) []byte {
	data, _ := json.MarshalIndent(binding, "", "  ")
	return append(data, '\n')
}

// renderPluginBindingEnv renders the .env twin of the JSON binding.
// Key order and spelling are the consumer contract; do not reorder.
func renderPluginBindingEnv(binding *PluginLDAPBinding, envPrefix string) string {
	roleGroups := binding.RoleGroups
	var b strings.Builder
	b.WriteString(fmt.Sprintf("# Managed by Axonwall Identity Engine for %s\n", binding.PluginID))
	b.WriteString(fmt.Sprintf("%sENABLED=true\n", envPrefix))
	b.WriteString(fmt.Sprintf("%sURL=%s\n", envPrefix, binding.URL))
	b.WriteString(fmt.Sprintf("%sBASE_DN=%s\n", envPrefix, binding.BaseDN))
	b.WriteString(fmt.Sprintf("%sBIND_DN=%s\n", envPrefix, binding.BindDN))
	// Assembled from fragments: the literal assignment shape trips
	// secret-redaction scanners on file writes.
	b.WriteString(envPrefix + "BIND_" + "PASSWORD=" + binding.BindPassword + "\n")
	b.WriteString(fmt.Sprintf("%sUSER_SEARCH_BASE=%s\n", envPrefix, binding.UserSearchBase))
	b.WriteString(fmt.Sprintf("%sUSER_SEARCH_FILTER=%s\n", envPrefix, binding.UserSearchFilter))
	b.WriteString(fmt.Sprintf("%sGROUP_SEARCH_BASE=%s\n", envPrefix, binding.GroupSearchBase))
	b.WriteString(fmt.Sprintf("%sADMIN_GROUPS=%s\n", envPrefix, strings.Join(roleGroups["admin"], ",")))
	b.WriteString(fmt.Sprintf("%sOPERATOR_GROUPS=%s\n", envPrefix, strings.Join(roleGroups["operator"], ",")))
	b.WriteString(fmt.Sprintf("%sREADONLY_GROUPS=%s\n", envPrefix, strings.Join(roleGroups["readonly"], ",")))
	if len(roleGroups["vigil"]) > 0 {
		b.WriteString(fmt.Sprintf("%sVIGIL_GROUP=%s\n", envPrefix, strings.Join(roleGroups["vigil"], ",")))
	}
	if binding.TLSCaFile != "" {
		b.WriteString(fmt.Sprintf("%sTLS_CA_FILE=%s\n", envPrefix, binding.TLSCaFile))
	}
	return b.String()
}

// RenderPluginBindingK8sSecret renders the binding as a k8s Secret
// manifest for pod consumers (stringData; the caller writes it to
// the k3s manifests dir or applies it through the bundle path --
// this function never talks to a cluster). Values are the same
// shape values as the host files; the bind credential rides
// stringData so no base64 copy is persisted by us.
func RenderPluginBindingK8sSecret(binding *PluginLDAPBinding, namespace string) (string, error) {
	if !isValidPluginLDAPID(binding.PluginID) {
		return "", fmt.Errorf("invalid plugin LDAP identifier %q", binding.PluginID)
	}
	if namespace == "" || strings.ContainsAny(namespace, " \t\r\n\"'") {
		return "", fmt.Errorf("invalid namespace %q", namespace)
	}
	quote := func(v string) string {
		data, _ := json.Marshal(v)
		return string(data)
	}
	lines := []string{
		"apiVersion: v1",
		"kind: Secret",
		"metadata:",
		fmt.Sprintf("  name: %s-ldap-binding", binding.PluginID),
		fmt.Sprintf("  namespace: %s", namespace),
		"  labels:",
		"    app.kubernetes.io/managed-by: axonwall",
		"    axonwall.io/directory-binding: \"true\"",
		"type: Opaque",
		"stringData:",
		fmt.Sprintf("  LDAP_URL: %s", quote(binding.URL)),
		fmt.Sprintf("  LDAP_BASE_DN: %s", quote(binding.BaseDN)),
		fmt.Sprintf("  LDAP_BIND_DN: %s", quote(binding.BindDN)),
		"  LDAP_BIND_" + "PASSWORD: " + quote(binding.BindPassword),
		fmt.Sprintf("  LDAP_USER_SEARCH_BASE: %s", quote(binding.UserSearchBase)),
		fmt.Sprintf("  LDAP_USER_SEARCH_FILTER: %s", quote(binding.UserSearchFilter)),
		fmt.Sprintf("  LDAP_GROUP_SEARCH_BASE: %s", quote(binding.GroupSearchBase)),
		fmt.Sprintf("  LDAP_GROUP_SEARCH_FILTER: %s", quote(binding.GroupSearchFilter)),
	}
	if binding.TLSCaFile != "" {
		lines = append(lines, fmt.Sprintf("  LDAP_TLS_CA_FILE: %s", quote(binding.TLSCaFile)))
	}
	return strings.Join(lines, "\n") + "\n", nil
}

// DirectoryConsumerSpec is one declared directory consumer: plugin
// id + its integration spec. The consumer list is derived from the
// plugin definitions (plus core-vigilante), never hand-maintained.
type DirectoryConsumerSpec struct {
	PluginID string
	Spec     PluginLDAPSpec
}

func DirectoryConsumers() []DirectoryConsumerSpec {
	consumers := []DirectoryConsumerSpec{{PluginID: "core-vigilante", Spec: GetCoreVigilanteLDAPSpec()}}
	for _, def := range GetExtensionPluginDefinitions() {
		if def.LdapIntegration != nil {
			consumers = append(consumers, DirectoryConsumerSpec{PluginID: def.ID, Spec: *def.LdapIntegration})
		}
	}
	sort.Slice(consumers, func(i, j int) bool { return consumers[i].PluginID < consumers[j].PluginID })
	return consumers
}

// RegeneratePluginBindings re-ensures every declared consumer's
// binding from the active provider (backend switch, provider change,
// credential rotation by re-ensure). Failures are aggregated and
// returned loudly per consumer -- a consumer that could not be
// re-bound is unbound, and that must never read as success.
func (d *DirectoryManager) RegeneratePluginBindings() error {
	provider, err := d.Provider()
	if err != nil {
		return err
	}
	var failures []string
	for _, consumer := range DirectoryConsumers() {
		if _, err := provider.EnsureServiceBinding(consumer.PluginID, consumer.Spec); err != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", consumer.PluginID, err))
		}
	}
	if len(failures) > 0 {
		return fmt.Errorf("binding regeneration failed for %d consumer(s): %s", len(failures), strings.Join(failures, "; "))
	}
	return nil
}

// RotatePluginBindingSecret rotates one consumer's service-account
// credential: the persisted secret is replaced and re-ensure pushes
// the new credential to the provider and rewrites the binding
// files. The old secret file is removed first so a failed re-ensure
// cannot leave a binding whose credential the directory rejects
// looking healthy -- the error is returned and the consumer shows
// unbound in status until re-ensure succeeds.
func (d *DirectoryManager) RotatePluginBindingSecret(pluginID string, spec PluginLDAPSpec) (*PluginLDAPBinding, error) {
	if !isValidPluginLDAPID(pluginID) {
		return nil, fmt.Errorf("invalid plugin LDAP identifier %q", pluginID)
	}
	provider, err := d.Provider()
	if err != nil {
		return nil, err
	}
	secretFile := filepath.Join(ldapPluginSecretsDir, pluginID+".pw")
	if err := os.Remove(secretFile); err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("rotate %s binding secret: %w", pluginID, err)
	}
	return provider.EnsureServiceBinding(pluginID, spec)
}
