package conformance

import (
	"testing"

	base "github.com/otpki/pkcs11/conformance"
	"github.com/otpki/pkcs11/vendors/futurex"
)

// TestConformance runs the Futurex HSM profile. It skips unless PKCS11_MODULE
// points at libfuturex-hsm-pkcs11.so.
func TestConformance(t *testing.T) {
	base.Test(t, Profile(), base.WithVendorModules(futurex.All()...))
}
