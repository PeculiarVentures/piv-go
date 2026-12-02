package app

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/emulator"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestParsePINPolicy(t *testing.T) {
	tests := []struct {
		input string
		want  byte
	}{
		{input: "", want: piv.PinPolicyDefault},
		{input: "default", want: piv.PinPolicyDefault},
		{input: "never", want: piv.PinPolicyNever},
		{input: "once", want: piv.PinPolicyOnce},
		{input: "always", want: piv.PinPolicyAlways},
	}
	for _, test := range tests {
		if got, err := ParsePINPolicy(test.input); err != nil || got != test.want {
			t.Fatalf("ParsePINPolicy(%q) = 0x%02X, %v; want 0x%02X", test.input, got, err, test.want)
		}
	}
	if _, err := ParsePINPolicy("sometimes"); err == nil {
		t.Fatal("expected error for unsupported PIN policy")
	}
}

func TestParseTouchPolicy(t *testing.T) {
	tests := []struct {
		input string
		want  byte
	}{
		{input: "", want: piv.TouchPolicyDefault},
		{input: "default", want: piv.TouchPolicyDefault},
		{input: "never", want: piv.TouchPolicyNever},
		{input: "always", want: piv.TouchPolicyAlways},
		{input: "cached", want: piv.TouchPolicyCached},
	}
	for _, test := range tests {
		if got, err := ParseTouchPolicy(test.input); err != nil || got != test.want {
			t.Fatalf("ParseTouchPolicy(%q) = 0x%02X, %v; want 0x%02X", test.input, got, err, test.want)
		}
	}
	if _, err := ParseTouchPolicy("sometimes"); err == nil {
		t.Fatal("expected error for unsupported touch policy")
	}
}

func TestParsePrivateKeyData(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	pkcs8DER, err := x509.MarshalPKCS8PrivateKey(ecKey)
	if err != nil {
		t.Fatalf("marshal PKCS8: %v", err)
	}
	sec1DER, err := x509.MarshalECPrivateKey(ecKey)
	if err != nil {
		t.Fatalf("marshal SEC1: %v", err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	pkcs1DER := x509.MarshalPKCS1PrivateKey(rsaKey)

	inputs := map[string][]byte{
		"pkcs8-pem": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8DER}),
		"pkcs8-der": pkcs8DER,
		"sec1-pem":  pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1DER}),
		"sec1-der":  sec1DER,
		"pkcs1-pem": pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: pkcs1DER}),
		"pkcs1-der": pkcs1DER,
	}
	for name, input := range inputs {
		key, err := ParsePrivateKeyData(input)
		if err != nil {
			t.Fatalf("%s: ParsePrivateKeyData() error = %v", name, err)
		}
		switch key.(type) {
		case *ecdsa.PrivateKey, *rsa.PrivateKey:
		default:
			t.Fatalf("%s: unexpected key type %T", name, key)
		}
	}
	if _, err := ParsePrivateKeyData([]byte("not a key")); err == nil {
		t.Fatal("expected error for invalid private key input")
	}
}

func TestKeyImportRejectsUnsupportedAlgorithm(t *testing.T) {
	service := NewMutationService(nil, nil, bytes.NewReader(nil), &bytes.Buffer{})
	// ML-DSA has no import flow and gap-rejects before reading input.
	_, err := service.KeyImport(context.Background(), KeyImportRequest{Slot: piv.SlotSignature, Algorithm: piv.AlgMLDSA65, AlgorithmName: "mldsa65", Path: "missing.pem"})
	if err == nil {
		t.Fatal("expected error for unsupported import algorithm")
	}
}

func TestKeyImportMLKEM512SeedValidates(t *testing.T) {
	// ML-KEM-512 now derives via circl: a 64-byte seed must pass
	// import validation instead of gap-rejecting.
	seed := bytes.Repeat([]byte{0xD5}, piv.MLKEMSeedLength)
	privateKey, err := ParsePrivateKeyForAlgorithm(seed, piv.AlgMLKEM512)
	if err != nil {
		t.Fatalf("ParsePrivateKeyForAlgorithm(512) error = %v", err)
	}
	if err := checkImportKeyMatch(piv.AlgMLKEM512, privateKey); err != nil {
		t.Fatalf("checkImportKeyMatch(512) error = %v", err)
	}
	if _, err := piv.MLKEMEncapsulationKeyFromSeed(piv.AlgMLKEM512, seed); err != nil {
		t.Fatalf("MLKEMEncapsulationKeyFromSeed(512) error = %v", err)
	}
}

func TestKeyImportRejectsKeyMismatch(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(rsaKey)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	path := filepath.Join(t.TempDir(), "rsa.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o644); err != nil {
		t.Fatalf("write key: %v", err)
	}
	card := emulator.NewCard()
	stubSelect(card)
	service := NewMutationService(newPQCResolver(card, "YubiKey Test"), nil, bytes.NewReader(nil), &bytes.Buffer{})
	_, err = service.KeyImport(context.Background(), KeyImportRequest{Global: GlobalOptions{Reader: "YubiKey Test", NonInteractive: true}, Slot: piv.SlotSignature, Algorithm: piv.AlgECCP256, AlgorithmName: "p256", Path: path})
	if err == nil || !strings.Contains(err.Error(), "key type mismatch") || hasAPDU(card, 0xFE) || hasAPDU(card, 0x87) {
		t.Fatalf("invalid private key should fail before import or authentication: %v", err)
	}
}

func TestManagedKeyMutationsRejectUnsupportedTargets(t *testing.T) {
	ctx := context.Background()
	der := mustTestCertificate(t)
	wantKey, err := piv.CertificatePublicKey(der)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, reader, adapter string
		action                string
	}{
		{name: "explicit standard generation", reader: "YubiKey Test", adapter: "standard", action: "generate"},
		{name: "explicit standard import", reader: "YubiKey Test", adapter: "standard", action: "import"},
		{name: "auto unknown generation", reader: "Generic PIV Test", action: "generate"},
		{name: "auto unknown import", reader: "Generic PIV Test", action: "import"},
		{name: "SafeNet import", reader: "SafeNet Fusion Test", action: "import"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card, service, options := newCertificateMutationTestService(t, tc.reader)
			options.Adapter = tc.adapter
			stubCertificateObjects(card.Card, map[uint][]byte{piv.ObjectCertDigitalSig: certificateTestObject(der)})
			service.input = mutationInput(func() string {
				t.Error("unsupported operation requested private material or a credential")
				return ""
			})
			managementKey := SecretRequest{Label: "management key", ReadFromStdin: true}
			var err error
			if tc.action == "generate" {
				_, err = service.KeyGenerate(ctx, KeyGenerateRequest{Global: options, Slot: piv.SlotSignature, Algorithm: piv.AlgECCP256, AlgorithmName: "p256", ManagementKey: managementKey})
			} else {
				_, err = service.KeyImport(ctx, KeyImportRequest{Global: options, Slot: piv.SlotSignature, Algorithm: piv.AlgECCP256, AlgorithmName: "p256", Path: "-", ManagementKey: managementKey})
			}
			if mapped := (&ErrorMapper{}).Map(err); mapped == nil || mapped.Code != "unsupported-capability" || !strings.Contains(mapped.Hint, "--adapter") {
				t.Fatalf("unsupported %s error = %+v", tc.action, mapped)
			}
			for _, ins := range []byte{0x87, 0x47, 0xFE, 0xDB} {
				if hasAPDU(card.Card, ins) {
					t.Fatalf("unsupported %s transmitted INS %02X", tc.action, ins)
				}
			}
			card.requireClosed(t, 0)

			info := NewInfoService(service.targets)
			response, err := info.KeyPublic(ctx, ExportRequest{Global: options, Slot: piv.SlotSignature, Format: "der"})
			if err != nil {
				t.Fatal(err)
			}
			key, err := x509.ParsePKIXPublicKey(response.rawOutput)
			if err != nil || !piv.PublicKeysEqual(key, wantKey) {
				t.Fatalf("public key after rejected replacement = %v, %v", key, err)
			}
		})
	}
}

func TestSafeNetUnsupportedGenerationDoesNotAuthenticate(t *testing.T) {
	card, service, options := newCertificateMutationTestService(t, "SafeNet Fusion Test")
	service.input = strings.NewReader("01020304050607080102030405060708\n")
	_, err := service.KeyGenerate(context.Background(), KeyGenerateRequest{
		Global: options, Slot: piv.SlotSignature, Algorithm: piv.AlgRSA3072, AlgorithmName: "rsa3072",
		ManagementKey: SecretRequest{Label: "management key", ReadFromStdin: true},
	})
	if mapped := (&ErrorMapper{}).Map(err); mapped == nil || mapped.Code != "unsupported-capability" {
		t.Fatalf("SafeNet RSA-3072 generation error = %+v", mapped)
	}
	if hasAPDU(card.Card, 0x87) || hasAPDU(card.Card, 0x47) || hasAPDU(card.Card, 0xDB) {
		t.Fatal("unsupported SafeNet generation authenticated or changed card state")
	}
	card.requireClosed(t, 1)
}

func TestGenerateKeyPairWithPoliciesRejectsPoliciesOnStandardToken(t *testing.T) {
	runtime := adapters.NewRuntime(&adapters.Session{}, nil)
	if _, err := generateKeyPairWithPolicies(runtime, piv.SlotSignature, piv.AlgECCP256, piv.PinPolicyOnce, piv.TouchPolicyDefault); err == nil {
		t.Fatal("expected unsupported error for non-default policies on standard token")
	}
}
