// Package conformance holds the Futurex HSM conformance profile. It runs
// against a real Futurex Excrypt HSM; there is no container fixture.
package conformance

import (
	"fmt"
	"os"
	"slices"
	"time"

	pkcs11 "github.com/otpki/pkcs11"
	base "github.com/otpki/pkcs11/conformance"
	"github.com/otpki/pkcs11/vendors/futurex"
)

// Profile returns the Futurex HSM suite: the hardware matrix with every case
// the library passes promoted to required. The HSM and library prerequisites
// are documented on package futurex.
func Profile() base.Profile {
	cases := base.HardwareMatrix(
		base.Case{
			Name: "aes-key-wrap-kwp", Kind: "wrap", Requirement: base.Disabled, Variant: "kwp",
			Notes: "forced_symmetric_usage makes AES keys encrypt/decrypt only",
		},
	)
	promote(cases,
		"random", "concurrent-random", "sha256-digest", "md5-digest",
		"rsa-pss-sha256", "rsa-pkcs1-sha256", "rsa-oaep-sha256",
		"rsa-pss-sha384", "rsa-pkcs1-sha384", "rsa-oaep-sha384",
		"rsa-pss-sha512", "rsa-pkcs1-sha512", "rsa-oaep-sha512", "rsa-pkcs1-encrypt",
		"rsa-pss-sha3-224", "rsa-pkcs1-sha3-224", "rsa-pss-sha3-256", "rsa-pkcs1-sha3-256",
		"rsa-pss-sha3-384", "rsa-pkcs1-sha3-384", "rsa-pss-sha3-512", "rsa-pkcs1-sha3-512",
		"ecdsa-p256", "ecdsa-p384", "ecdsa-p521",
		"ecdsa-p256-sha3-224", "ecdsa-p256-sha3-256", "ecdsa-p384-sha3-384", "ecdsa-p521-sha3-512",
		"ecdh-p256", "ecdh-p384", "ecdh-p521",
		"aes-128-gcm", "aes-128-cbc", "aes-128-ctr", "aes-128-ecb", "aes-128-ofb", "aes-128-cfb8", "aes-128-cfb128",
		"aes-192-gcm", "aes-192-cbc", "aes-192-ctr",
		"aes-256-gcm", "aes-256-cbc", "aes-256-ctr",
		"ml-kem-512", "ml-kem-768", "ml-kem-1024",
		"ml-dsa-44-direct", "ml-dsa-65-direct", "ml-dsa-87-direct",
		"x509-certificate-object",
	)
	annotate(cases,
		fmt.Sprintf("requires the HSM maximum request message length set to %d bytes (default 15360); "+
			"at the default, key generation returns CKR_DEVICE_MEMORY", futurex.MLDSARequestBytes),
		"ml-dsa-65-direct", "ml-dsa-87-direct",
	)
	return base.Profile{
		Module:   os.Getenv("PKCS11_MODULE"),
		Token:    base.TokenProfile{Label: os.Getenv("PKCS11_TOKEN_LABEL")},
		Login:    base.LoginProfile{Mode: pkcs11.LoginLazy, Role: pkcs11.UserRoleUser, PINEnv: "PKCS11_PIN"},
		Sessions: base.SessionProfile{Max: 16, IdleTimeout: 2 * time.Minute},
		Expected: base.ExpectedProfile{Adapter: futurex.ID, MinimumInterface: "3.2"},
		Suite: base.SuiteProfile{
			Timeout: 2 * time.Hour, CaseTimeout: 20 * time.Minute,
			Cleanup: true, Prefix: "otpki-fx", Concurrency: 8, Iterations: 20,
		},
		Cases: cases,
	}
}

func promote(cases []base.Case, names ...string) {
	selected := make(map[string]struct{}, len(names))
	for _, name := range names {
		selected[name] = struct{}{}
	}
	for index := range cases {
		if _, ok := selected[cases[index].Name]; ok {
			cases[index].Requirement = base.Required
		}
	}
}

// annotate records provider notes on named cases without changing their
// requirement, keeping the documented limitation beside the case it affects.
func annotate(cases []base.Case, note string, names ...string) {
	for index := range cases {
		if cases[index].Notes == "" && slices.Contains(names, cases[index].Name) {
			cases[index].Notes = note
		}
	}
}
