package middleware

import (
	"fmt"
	"testing"
)

func TestContainsCredentialMarker(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		value string
		want  bool
	}{
		{name: "empty"},
		{name: "ordinary body", value: `{"task":"pay invoice"}`},
		{name: "raw canonical", value: `{"key":"openshell:resolve:env:KEY"}`, want: true},
		{name: "raw provider", value: "token=OPENSHELL-RESOLVE-ENV-KEY", want: true},
		{name: "encoded canonical", value: "token=openshell%3Aresolve%3aenv%3AKEY", want: true},
		{name: "encoded provider", value: "%4fPENSHELL%2dRESOLVE%2DENV-KEY", want: true},
		{name: "malformed prefix before marker", value: "%zz&token=%6fpenshell%3aresolve%3aenv%3aKEY", want: true},
		{name: "partial marker", value: "openshell:resolve:env"},
		{name: "different case", value: "OpenShell:resolve:env:KEY"},
		{name: "invalid percent", value: "%xz%3Zopenshel"},
		{name: "trailing percent", value: "o%"},
		{name: "nested encoding stays encoded", value: "%256fpenshell%253aresolve%253aenv%253aKEY"},
		{name: "binary payload", value: "\xff\x00openshell:resolve:env:KEY", want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := containsCredentialMarker([]byte(tt.value)); got != tt.want {
				t.Fatalf("containsCredentialMarker() = %v, want %v", got, tt.want)
			}
		})
	}
	for _, marker := range []string{"openshell:resolve:env:", "OPENSHELL-RESOLVE-ENV-"} {
		for i := range len(marker) {
			value := marker[:i] + fmt.Sprintf("%%%02x", marker[i]) + marker[i+1:]
			if !containsCredentialMarker([]byte(value)) {
				t.Errorf("encoded marker byte %d was missed", i)
			}
		}
	}
}
