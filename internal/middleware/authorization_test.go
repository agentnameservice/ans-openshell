package middleware

import (
	"strings"
	"testing"
)

func TestNewSandboxIdentities(t *testing.T) {
	t.Parallel()
	ids := lookup{testIdentity: newIdentity(t, testIdentity, &fakeSigner{}, fullArtifacts())}
	tests := []struct {
		name     string
		bindings map[string]string
		ids      IdentityLookup
		wantErr  string
	}{
		{name: "approved binding", bindings: map[string]string{testSandbox: testIdentity}, ids: ids},
		{name: "empty denies all", ids: ids},
		{name: "missing lookup", wantErr: "lookup is required"},
		{name: "empty sandbox", bindings: map[string]string{"": testIdentity}, ids: ids, wantErr: "invalid sandbox"},
		{name: "whitespace sandbox", bindings: map[string]string{" sb-1": testIdentity}, ids: ids, wantErr: "invalid sandbox"},
		{name: "wildcard sandbox", bindings: map[string]string{"*": testIdentity}, ids: ids, wantErr: "invalid sandbox"},
		{name: "unknown identity", bindings: map[string]string{testSandbox: "other"}, ids: ids, wantErr: "unknown identity"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			authz, err := NewSandboxIdentities(tt.bindings, tt.ids)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("NewSandboxIdentities() error = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := authz.Allows(testSandbox, testIdentity); got != (len(tt.bindings) != 0) {
				t.Fatalf("Allows() = %v", got)
			}
			if authz.Allows("unapproved", testIdentity) || authz.Allows(testSandbox, "other") || authz.Allows("", "") {
				t.Fatal("unapproved binding was allowed")
			}
		})
	}
}

func TestSandboxIdentitiesCopiesApproval(t *testing.T) {
	t.Parallel()
	ids := lookup{testIdentity: newIdentity(t, testIdentity, &fakeSigner{}, fullArtifacts())}
	bindings := map[string]string{testSandbox: testIdentity}
	authz, err := NewSandboxIdentities(bindings, ids)
	if err != nil {
		t.Fatal(err)
	}
	bindings[testSandbox] = "other"
	bindings["unapproved"] = testIdentity
	if !authz.Allows(testSandbox, testIdentity) || authz.Allows("unapproved", testIdentity) {
		t.Fatal("mutating the input map changed approved bindings")
	}
}

func TestNewServiceRequiresAuthorizer(t *testing.T) {
	t.Parallel()
	defer func() {
		if recover() == nil {
			t.Fatal("NewService(nil authorizer) did not panic")
		}
	}()
	NewService(lookup{}, nil, nil, Config{}, nil)
}
