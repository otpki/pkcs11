// Package futurex provides the vendor module for the Futurex HSM PKCS #11
// library (libfuturex-hsm-pkcs11.so), which talks to a Futurex Excrypt HSM
// over the HSM's Excrypt REST port.
//
// The library is standard PKCS #11 3.2 and needs no template, mechanism, or
// error translation, so the module is declarative. Its deployment
// prerequisites are recorded in the Conformance notes and summarized below.
//
// # HSM and library configuration
//
//   - Multi-usage keys must be enabled on the HSM. Without it, an Excrypt HSM
//     stores one usage class per key and refuses the driver's default key
//     templates.
//   - The library setting pkcs11.forced_symmetric_usage "ED" makes AES keys
//     encrypt/decrypt only. AES key wrapping (CKM_AES_KEY_WRAP_KWP) is
//     therefore unavailable in that configuration.
//   - ML-DSA-65 and ML-DSA-87 key generation needs the HSM's maximum request
//     message length raised from its 15,360-byte default to 32,768 bytes
//     (MLDSARequestBytes). At the default the HSM rejects the request and the
//     library returns CKR_DEVICE_MEMORY. ML-DSA-44 fits the default.
package futurex

import (
	pkcs11 "github.com/otpki/pkcs11"
	"github.com/otpki/pkcs11/vendorkit"
)

const (
	// ID identifies the Futurex HSM PKCS #11 library.
	ID pkcs11.AdapterFamily = "futurex-hsm"

	// MLDSARequestBytes is the HSM maximum request message length that
	// ML-DSA-65 and ML-DSA-87 key generation needs. The HSM default is
	// 15,360 bytes, which is enough for ML-DSA-44 only.
	MLDSARequestBytes = 32768
)

// New returns the module for the Futurex HSM PKCS #11 library.
func New() pkcs11.VendorModule {
	return vendorkit.MustNew(pkcs11.VendorDefinition{
		ID: ID, Name: "Futurex HSM", Priority: 100,
		Source: "Futurex HSM PKCS #11 library against an Excrypt HSM, live conformance run",
		Match: pkcs11.VendorMatchSpec{
			Manufacturers: []string{"futurex"}, ModulePaths: []string{"libfuturex-hsm-pkcs11"},
			MinimumTextMatches: 2,
		},
		Discovery: pkcs11.VendorDiscovery{
			EnvironmentVariables: []string{"FXHSM_PKCS11_MODULE"},
			ModuleNames:          map[string][]string{"linux": {"libfuturex-hsm-pkcs11.so"}},
			SearchDirectories:    map[string][]string{"linux": {"/usr/local/lib"}},
		},
		Catalog:  pkcs11.VendorCatalog{Level: pkcs11.CatalogStandardOnly, Source: "Futurex HSM PKCS #11 library"},
		Behavior: pkcs11.VendorBehavior{NetworkBacked: true},
		Conformance: pkcs11.VendorConformance{
			Notes: "Requires a Futurex Excrypt HSM with the Excrypt REST port enabled, multi-usage keys enabled, " +
				"and an FXHSM_CONFIG file with pkcs11.forced_symmetric_usage \"ED\". " +
				"ML-DSA-65/87 key generation requires the HSM maximum request message length set to 32768 bytes " +
				"(default 15360); at the default the library returns CKR_DEVICE_MEMORY.",
		},
	})
}

// All returns every Futurex module.
func All() []pkcs11.VendorModule { return []pkcs11.VendorModule{New()} }
