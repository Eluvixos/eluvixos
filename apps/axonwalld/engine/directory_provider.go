package engine

import (
	"errors"
	"fmt"
	"strings"
)

// Directory provider abstraction (capability program slice 2.1, design
// D8). The daemon's directory coupling used to be literal: consumers
// checked for the `directory-ldap` plugin id and silently skipped
// provisioning when it was disabled, so a consumer could report
// success while unbound. The provider interface is the seam the
// FreeIPA backend (Phase 4, Track C) plugs into: `identity.backend`
// selects the provider, OpenLDAP is the first implementation wrapping
// the existing DirectoryManager behaviour, and a backend with no
// provider yet is an explicit status error -- never a silent
// fallback to OpenLDAP and never a silent skip.

type DirectoryBackend string

const (
	DirectoryBackendOpenLDAP DirectoryBackend = "openldap"
	DirectoryBackendFreeIPA  DirectoryBackend = "freeipa"
)

// ErrDirectoryBackendNotAvailable is returned when the selected
// identity backend has no provider implementation yet (FreeIPA until
// Phase 4). Callers must surface it; falling back to another backend
// would bind consumers to the wrong directory.
var ErrDirectoryBackendNotAvailable = errors.New("directory backend not yet available")

// DirectoryProviderShape is everything a consumer needs to bind to
// the active directory without hardcoding a DIT: URI, search bases,
// filters, and group semantics. OpenLDAP and FreeIPA differ in all
// of these (ou=users + posixGroup/memberUid vs cn=users,cn=accounts +
// POSIX groups with member/memberOf), so consumers consume the shape
// (slice 2.4) instead of assuming the OpenLDAP tree.
type DirectoryProviderShape struct {
	Backend           DirectoryBackend `json:"backend"`
	URI               string           `json:"uri"`
	BaseDN            string           `json:"baseDn"`
	UserSearchBase    string           `json:"userSearchBase"`
	UserSearchFilter  string           `json:"userSearchFilter"`
	GroupSearchBase   string           `json:"groupSearchBase"`
	GroupSearchFilter string           `json:"groupSearchFilter"`
	// GroupMemberAttr is the attribute on a group entry naming its
	// members: memberUid (OpenLDAP posixGroup, values are uids) or
	// member (FreeIPA, values are user DNs; memberOf on the user).
	GroupMemberAttr   string   `json:"groupMemberAttr"`
	GroupObjectClass  string   `json:"groupObjectClass"`
	UserObjectClasses []string `json:"userObjectClasses"`
	SSHKeyAttr        string   `json:"sshKeyAttr"`
	// ServiceAccountBase is where per-consumer service bind accounts
	// live; consumers never construct service DNs themselves, the
	// binding file carries the exact BindDN.
	ServiceAccountBase string `json:"serviceAccountBase"`
	// UserDNTemplate contains %u for auth_bind consumers (mail
	// submission, FreeRADIUS PAP).
	UserDNTemplate string `json:"userDnTemplate"`
	TLSCaFile      string `json:"tlsCaFile,omitempty"`
}

// OpenLDAPShape is the lightweight-tier shape. Its values are
// byte-identical to the binding files written before the provider
// abstraction (slice 2.2 golden test pins this).
func OpenLDAPShape(baseDN, tlsCaFile string) DirectoryProviderShape {
	return DirectoryProviderShape{
		Backend:            DirectoryBackendOpenLDAP,
		URI:                "ldap://127.0.0.1:389",
		BaseDN:             baseDN,
		UserSearchBase:     "ou=users," + baseDN,
		UserSearchFilter:   "(uid={username})",
		GroupSearchBase:    "ou=groups," + baseDN,
		GroupSearchFilter:  "(|(memberUid={username})(member={userDn}))",
		GroupMemberAttr:    "memberUid",
		GroupObjectClass:   "posixGroup",
		UserObjectClasses:  []string{"inetOrgPerson", "posixAccount"},
		SSHKeyAttr:         "sshPublicKey",
		ServiceAccountBase: "ou=services," + baseDN,
		UserDNTemplate:     "uid=%u,ou=users," + baseDN,
		TLSCaFile:          tlsCaFile,
	}
}

// FreeIPAShape is the enterprise-tier shape (design section 4): the
// DIT, group semantics, and SSH key attribute a FreeIPA provider
// will serve. It exists now so consumer compilers can be goldened
// against both shapes (slice 2.4) before the provider lands; the
// provider itself is not available until Phase 4 and selecting the
// backend is a loud error, so this shape is never silently served
// by OpenLDAP. uri is the SAN-valid LDAPS FQDN URI the Phase 4
// exposure slice supplies.
func FreeIPAShape(baseDN, uri, tlsCaFile string) DirectoryProviderShape {
	if strings.TrimSpace(uri) == "" {
		uri = "ldaps://127.0.0.1:636"
	}
	return DirectoryProviderShape{
		Backend:            DirectoryBackendFreeIPA,
		URI:                uri,
		BaseDN:             baseDN,
		UserSearchBase:     "cn=users,cn=accounts," + baseDN,
		UserSearchFilter:   "(uid={username})",
		GroupSearchBase:    "cn=groups,cn=accounts," + baseDN,
		GroupSearchFilter:  "(member={userDn})",
		GroupMemberAttr:    "member",
		GroupObjectClass:   "posixGroup",
		UserObjectClasses:  []string{"inetOrgPerson", "posixAccount"},
		SSHKeyAttr:         "ipaSshPubKey",
		ServiceAccountBase: "cn=sysaccounts,cn=etc," + baseDN,
		UserDNTemplate:     "uid=%u,cn=users,cn=accounts," + baseDN,
		TLSCaFile:          tlsCaFile,
	}
}

// ShapeForBackend returns the consumer shape for a backend. Unknown
// backends are an error, not a default.
func ShapeForBackend(backend DirectoryBackend, baseDN, uri, tlsCaFile string) (DirectoryProviderShape, error) {
	switch backend {
	case DirectoryBackendOpenLDAP, "":
		return OpenLDAPShape(baseDN, tlsCaFile), nil
	case DirectoryBackendFreeIPA:
		return FreeIPAShape(baseDN, uri, tlsCaFile), nil
	default:
		return DirectoryProviderShape{}, fmt.Errorf("unknown identity backend %q (expected openldap or freeipa)", backend)
	}
}

// DirectoryProvider is the daemon-side directory contract: user/group
// CRUD, service-account provisioning (bindings), password-policy
// application, and status. Implementations: OpenLDAP (below, wrapping
// DirectoryManager); FreeIPA in Phase 4.
type DirectoryProvider interface {
	Backend() DirectoryBackend
	Shape() DirectoryProviderShape
	// Available reports whether the provider can serve now. A
	// selected-but-unavailable backend is a status error everywhere,
	// never a reason to skip provisioning quietly.
	Available() error
	ListUsers() ([]LocalUser, error)
	ListGroups() ([]LocalGroup, error)
	CreateUser(req CreateUserRequest) error
	UpdateUser(username string, req UpdateUserRequest) error
	DeleteUser(username string, removeHome bool) error
	EnsureGroupExists(groupName string, preferredGID int) (int, error)
	EnsureServiceBinding(pluginID string, spec PluginLDAPSpec) (*PluginLDAPBinding, error)
	UpdatePasswordPolicy(policy PasswordPolicyConfig) error
	Status() DirectoryStatus
}

type openLDAPProvider struct{ dm *DirectoryManager }

func (p *openLDAPProvider) Backend() DirectoryBackend { return DirectoryBackendOpenLDAP }
func (p *openLDAPProvider) Available() error          { return nil }
func (p *openLDAPProvider) Shape() DirectoryProviderShape {
	p.dm.mu.RLock()
	baseDN := p.dm.baseDN
	p.dm.mu.RUnlock()
	ca := ""
	for _, cand := range ldapTLSCACandidates() {
		if fileExists(cand) {
			ca = cand
			break
		}
	}
	return OpenLDAPShape(baseDN, ca)
}
func (p *openLDAPProvider) ListUsers() ([]LocalUser, error)   { return p.dm.ListUsers() }
func (p *openLDAPProvider) ListGroups() ([]LocalGroup, error) { return p.dm.ListGroups() }
func (p *openLDAPProvider) CreateUser(req CreateUserRequest) error {
	return p.dm.CreateUser(req)
}
func (p *openLDAPProvider) UpdateUser(username string, req UpdateUserRequest) error {
	return p.dm.UpdateUser(username, req)
}
func (p *openLDAPProvider) DeleteUser(username string, removeHome bool) error {
	return p.dm.DeleteUser(username, removeHome)
}
func (p *openLDAPProvider) EnsureGroupExists(groupName string, preferredGID int) (int, error) {
	return p.dm.EnsureLDAPGroupExists(groupName, preferredGID)
}
func (p *openLDAPProvider) EnsureServiceBinding(pluginID string, spec PluginLDAPSpec) (*PluginLDAPBinding, error) {
	return p.dm.EnsurePluginLDAPIntegration(pluginID, spec)
}
func (p *openLDAPProvider) UpdatePasswordPolicy(policy PasswordPolicyConfig) error {
	return p.dm.UpdatePasswordPolicy(policy)
}
func (p *openLDAPProvider) Status() DirectoryStatus { return p.dm.GetStatus() }

// Backend returns the selected identity backend (openldap when unset,
// so zero-value managers in tests and legacy state keep working).
func (d *DirectoryManager) Backend() DirectoryBackend {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.backend == "" {
		return DirectoryBackendOpenLDAP
	}
	return d.backend
}

// SetBackend selects the identity backend from DesiredState
// `identity.backend`. Unknown values are rejected loudly.
func (d *DirectoryManager) SetBackend(backend DirectoryBackend) error {
	switch backend {
	case DirectoryBackendOpenLDAP, DirectoryBackendFreeIPA:
	case "":
		backend = DirectoryBackendOpenLDAP
	default:
		return fmt.Errorf("unknown identity backend %q (expected openldap or freeipa)", backend)
	}
	d.mu.Lock()
	d.backend = backend
	d.mu.Unlock()
	return nil
}

// Provider returns the active directory provider, or an explicit
// not-available error when the selected backend has no configured
// provider. There is deliberately no fallback:
// silently serving OpenLDAP under a freeipa selection would bind
// every consumer to the wrong directory.
func (d *DirectoryManager) Provider() (DirectoryProvider, error) {
	switch backend := d.Backend(); backend {
	case DirectoryBackendOpenLDAP:
		return &openLDAPProvider{dm: d}, nil
	case DirectoryBackendFreeIPA:
		d.mu.RLock()
		provider := d.freeIpa
		d.mu.RUnlock()
		if provider == nil {
			return nil, fmt.Errorf("%w: identity.backend is freeipa but no FreeIPA provider is configured (freeipa section disabled or not applied); consumers are unbound, not silently served by OpenLDAP", ErrDirectoryBackendNotAvailable)
		}
		return provider, nil
	default:
		return nil, fmt.Errorf("unknown identity backend %q (expected openldap or freeipa)", backend)
	}
}
