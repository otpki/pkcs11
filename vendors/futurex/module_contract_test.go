package futurex

import (
	"strings"
	"testing"

	"github.com/otpki/pkcs11/vendortest"
)

func TestModuleContract(t *testing.T) {
	for _, module := range All() {
		vendortest.Module(t, module)
	}
}

func TestConformanceNotesRecordMLDSARequestSize(t *testing.T) {
	notes := New().Definition().Conformance.Notes
	for _, want := range []string{"32768", "forced_symmetric_usage", "multi-usage"} {
		if !strings.Contains(notes, want) {
			t.Errorf("conformance notes do not mention %q: %s", want, notes)
		}
	}
}
