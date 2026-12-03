package main

import (
	"bytes"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"io"
	"testing"

	"github.com/PeculiarVentures/piv-go/emulator"
	"github.com/PeculiarVentures/piv-go/internal/cli/app"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestPQKeyImportPKCS8CLI(t *testing.T) {
	const reader = "YubiKey Test"
	const mgmEnv = "PIV_TEST_PQ_IMPORT_MGM_KEY"
	t.Setenv(mgmEnv, "01020304050607080102030405060708")
	seed, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Bytes: make([]byte, piv.MLKEMSeedLength)})
	if err != nil {
		t.Fatal(err)
	}
	der, err := asn1.Marshal(struct {
		Version   int
		Algorithm pkix.AlgorithmIdentifier
		Key       []byte
	}{Algorithm: pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 2}}, Key: seed})
	if err != nil {
		t.Fatal(err)
	}
	encoded := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	badFirstBlock := []byte("-----BEGIN PRIVATE KEY-----\n%%%\n-----END PRIVATE KEY-----\n")
	for _, tc := range []struct {
		name, algorithm string
		input           []byte
		wantError       bool
	}{
		{name: "PEM", algorithm: "mlkem768", input: encoded},
		{name: "DER", algorithm: "mlkem768", input: der},
		{name: "parameter mismatch", algorithm: "mlkem512", input: encoded, wantError: true},
		{name: "malformed first block", algorithm: "mlkem768", input: append(badFirstBlock, encoded...), wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := newReadyCard().(*emulator.Card)
			targets := app.NewTargetResolver(fakeCardContextFactory{
				builders: map[string]func() piv.Card{reader: func() piv.Card { return card }},
			}, nil, bytes.NewReader(nil), io.Discard)
			cli, stdout, stderr := newTestCLI(t, targets, bytes.NewReader(tc.input))
			args := []string{"key", "import", "9d", "--alg", tc.algorithm, "--in", "-", "--reader", reader, "--mgm-env", mgmEnv, "--non-interactive", "--json"}
			if !tc.wantError {
				args = append(args, "--dry-run")
			}
			err := executeCLI(cli, args...)
			if (err != nil) != tc.wantError {
				t.Fatalf("key import error = %v, stdout = %s, stderr = %s", err, stdout, stderr)
			}
			if !tc.wantError {
				var envelope commandEnvelope
				if err := json.Unmarshal(stdout.Bytes(), &envelope); err != nil {
					t.Fatal(err)
				}
				var result app.MutationResult
				if err := json.Unmarshal(envelope.Result, &result); err != nil || !result.DryRun || result.Changed || result.Algorithm != tc.algorithm {
					t.Fatalf("unexpected key import result %+v, err=%v", result, err)
				}
			}
			for _, command := range card.TransmittedCommands {
				switch command[1] {
				case piv.InsImportKey, 0x87, 0xDB:
					t.Fatalf("unexpected write or authentication command 0x%02x", command[1])
				}
			}
		})
	}
}
