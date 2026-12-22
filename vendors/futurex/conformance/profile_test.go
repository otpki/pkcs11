package conformance

import (
	"testing"

	base "github.com/otpki/pkcs11/conformance"
)

func TestProfile(t *testing.T) {
	profile := Profile()
	profile.Module = "/test/libfuturex-hsm-pkcs11.so"
	if err := profile.Validate(); err != nil {
		t.Fatal(err)
	}
	requirements := make(map[string]base.Requirement, len(profile.Cases))
	for _, testCase := range profile.Cases {
		requirements[testCase.Name] = testCase.Requirement
	}
	for _, name := range []string{
		"runtime", "sessions", "rsa-pss-sha256", "ecdsa-p256", "aes-256-gcm",
		"ml-kem-768", "ml-dsa-44-direct", "ml-dsa-65-direct", "ml-dsa-87-direct", "x509-certificate-object",
	} {
		if requirements[name] != base.Required {
			t.Errorf("%s requirement = %q, want required", name, requirements[name])
		}
	}
	knownDisabled := map[string]bool{
		"aes-key-wrap-kwp": true,
		"lms":              true, "hss": true, "xmss": true, "xmssmt": true, "idle-session-recovery": true,
	}
	for _, testCase := range profile.Cases {
		if (testCase.Requirement == base.Disabled) != knownDisabled[testCase.Name] {
			t.Errorf("%s requirement = %q, disabled expected %v", testCase.Name, testCase.Requirement, knownDisabled[testCase.Name])
		}
	}
}
