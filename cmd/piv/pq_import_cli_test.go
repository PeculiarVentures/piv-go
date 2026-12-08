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
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestPQKeyImportPKCS8CLI(t *testing.T) {
	const reader = "YubiKey Test"
	const mgmEnv = "PIV_TEST_PQ_IMPORT_MGM_KEY"
	t.Setenv(mgmEnv, "01020304050607080102030405060708")
	der := marshalPQSeedPKCS8(t, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 2}, make([]byte, piv.MLKEMSeedLength))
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

func TestMLDSAKeyImportPKCS8CLI(t *testing.T) {
	const reader = "YubiKey Test"
	const mgmEnv = "PIV_TEST_MLDSA_IMPORT_MGM_KEY"
	const algorithm = piv.AlgMLDSA65
	const slot = piv.SlotSignature
	t.Setenv(mgmEnv, "01020304050607080102030405060708")
	seed := bytes.Repeat([]byte{0x23}, piv.MLDSASeedLength)
	oid, ok := piv.MLDSAOIDForAlgorithm(algorithm)
	if !ok {
		t.Fatal("missing ML-DSA-65 OID")
	}
	input := marshalPQSeedPKCS8(t, oid, seed)
	public, err := piv.MLDSAPublicKeyFromSeed(algorithm, seed)
	if err != nil {
		t.Fatal(err)
	}
	card := newReadyCard().(*emulator.Card)
	card.SetSuccessResponse(0xFD, []byte{6, 0, 0})
	card.SetResponse(0xCB, nil, iso7816.SwFileNotFound)
	card.SetSuccessResponse(0xDB, nil)
	challenge := iso7816.EncodeTLV(0x7C, iso7816.EncodeTLV(0x81, []byte("0123456789abcdef")))
	card.EnqueueResponse(0x87, challenge, iso7816.SwSuccess)
	card.EnqueueResponse(0x87, nil, iso7816.SwSuccess)
	imported, checkedMetadata := false, false
	card.RegisterINSHandler(piv.InsImportKey, func(card *emulator.Card, raw []byte) ([]byte, error) {
		command, err := iso7816.ParseCommand(raw)
		if err != nil {
			t.Fatal(err)
		}
		if !card.InTransaction || imported || command.P1 != algorithm || command.P2 != byte(slot) ||
			!bytes.Equal(command.Data, iso7816.EncodeTLV(0x09, seed)) {
			t.Fatal("expected one ML-DSA IMPORT KEY with the input seed in the signature slot")
		}
		imported = true
		return emulator.BuildSuccessResponse(nil), nil
	})
	card.RegisterINSHandler(0xF7, func(card *emulator.Card, raw []byte) ([]byte, error) {
		if raw[3] != byte(slot) {
			return nil, emulator.ErrUnhandled
		}
		if !imported {
			return emulator.BuildResponse(nil, iso7816.SwReferencedDataNotFound), nil
		}
		if !card.InTransaction {
			t.Fatal("post-import metadata read outside the managed transaction")
		}
		checkedMetadata = true
		metadata := iso7816.EncodeTLV(0x01, []byte{algorithm})
		metadata = append(metadata, iso7816.EncodeTLV(0x02, []byte{2, 1})...)
		metadata = append(metadata, iso7816.EncodeTLV(0x04, iso7816.EncodeTLV(0x87, public))...)
		return emulator.BuildSuccessResponse(metadata), nil
	})
	targets := app.NewTargetResolver(fakeCardContextFactory{
		builders: map[string]func() piv.Card{reader: func() piv.Card { return card }},
	}, nil, bytes.NewReader(nil), io.Discard)
	cli, stdout, stderr := newTestCLI(t, targets, bytes.NewReader(input))
	if err := executeCLI(cli, "key", "import", "9c", "--alg", "mldsa65", "--in", "-", "--reader", reader, "--mgm-env", mgmEnv, "--non-interactive", "--json"); err != nil {
		t.Fatalf("key import error = %v, stdout = %s, stderr = %s", err, stdout, stderr)
	}
	if !imported || !checkedMetadata {
		t.Fatalf("expected key import and native metadata readback, got imported=%t, checkedMetadata=%t", imported, checkedMetadata)
	}
	var envelope commandEnvelope
	if err := json.Unmarshal(stdout.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	var result app.MutationResult
	if err := json.Unmarshal(envelope.Result, &result); err != nil {
		t.Fatal(err)
	}
	if envelope.Command != "key-import" || result.DryRun || !result.Changed || result.Algorithm != "mldsa65" {
		t.Fatalf("unexpected key import result: command=%q, result=%+v", envelope.Command, result)
	}
}

func marshalPQSeedPKCS8(t *testing.T, oid asn1.ObjectIdentifier, seed []byte) []byte {
	t.Helper()
	key, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Bytes: seed})
	if err != nil {
		t.Fatal(err)
	}
	der, err := asn1.Marshal(struct {
		Version   int
		Algorithm pkix.AlgorithmIdentifier
		Key       []byte
	}{Algorithm: pkix.AlgorithmIdentifier{Algorithm: oid}, Key: key})
	if err != nil {
		t.Fatal(err)
	}
	return der
}
