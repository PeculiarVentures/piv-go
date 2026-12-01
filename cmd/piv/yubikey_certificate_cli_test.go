package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"github.com/PeculiarVentures/piv-go/emulator"
	"github.com/PeculiarVentures/piv-go/internal/cli/app"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestYubiKeyCertImportTrustInstalledKeyOptIn(t *testing.T) {
	const reader = "YubiKey Test"
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certFile := func(serial int64) ([]byte, string) {
		t.Helper()
		certificate := &x509.Certificate{SerialNumber: big.NewInt(serial)}
		der, err := x509.CreateCertificate(rand.Reader, certificate, certificate, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "cert.der")
		if err := os.WriteFile(path, der, 0o600); err != nil {
			t.Fatal(err)
		}
		return der, path
	}
	der, path := certFile(1)
	card := newReadyCard().(*emulator.Card)
	standardRead := []byte{0x00, 0xCB, 0x3F, 0xFF, 0x05, 0x5C, 0x03, 0x5F, 0xC1, 0x0A}
	card.SetResponse(0xCB, nil, iso7816.SwFileNotFound)
	card.RegisterPrefixHandler(standardRead, func(_ *emulator.Card, _ []byte) ([]byte, error) {
		fields := append(iso7816.EncodeTLV(0x70, der), 0x71, 0x01, 0x00, 0xFE, 0x00)
		return emulator.BuildSuccessResponse(iso7816.EncodeTLV(0x53, fields)), nil
	})
	targets := app.NewTargetResolver(fakeCardContextFactory{
		builders: map[string]func() piv.Card{reader: func() piv.Card { return card }},
	}, nil, bytes.NewReader(nil), io.Discard)

	args := []string{"cert", "import", "9c", path, "--reader", reader, "--non-interactive", "--json"}
	cli, _, _ := newTestCLI(t, targets, bytes.NewReader(nil))
	if err := executeCLI(cli, args...); err == nil {
		t.Fatal("strict import accepted the installed certificate as its only source")
	}

	cli, stdout, stderr := newTestCLI(t, targets, bytes.NewReader(nil))
	if err := executeCLI(cli, append(args, "--trust-installed-cert-key")...); err != nil {
		t.Fatalf("certificate import with opt-in: %v, %s%s", err, stdout, stderr)
	}
	var envelope commandEnvelope
	if err := json.Unmarshal(stdout.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	var result app.MutationResult
	if err := json.Unmarshal(envelope.Result, &result); err != nil || result.Changed {
		t.Fatalf("identical import returned %+v, err=%v", result, err)
	}
	for _, command := range card.TransmittedCommands {
		if command[1] == 0x20 || command[1] == 0x87 || command[1] == 0xDB {
			t.Fatalf("identical certificate import authenticated or wrote to the card: %X", command)
		}
	}

	_, renewal := certFile(2)
	const mgmEnv = "PIV_TEST_YUBIKEY_CERT_MGM_KEY"
	t.Setenv(mgmEnv, "01020304050607080102030405060708")
	challenge := iso7816.EncodeTLV(0x7C, iso7816.EncodeTLV(0x81, []byte("0123456789abcdef")))
	card.EnqueueResponse(0x87, challenge, iso7816.SwSuccess)
	card.EnqueueResponse(0x87, nil, iso7816.SwSuccess)
	card.SetSuccessResponse(0xDB, nil)
	card.TransmittedCommands = nil
	cli, stdout, stderr = newTestCLI(t, targets, bytes.NewReader(nil))
	args[3] = renewal
	if err := executeCLI(cli, append(args, "--trust-installed-cert-key", "--mgm-env", mgmEnv)...); err != nil {
		t.Fatalf("certificate renewal: %v, %s%s", err, stdout, stderr)
	}
	if err := json.Unmarshal(stdout.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(envelope.Result, &result); err != nil || !result.Changed {
		t.Fatalf("certificate renewal returned %+v, err=%v", result, err)
	}
	var writes int
	for _, command := range card.TransmittedCommands {
		if command[1] == 0xDB {
			writes++
		}
		if command[1] == 0x20 || command[1] == 0x87 && command[3] != byte(piv.SlotManagement) {
			t.Fatalf("certificate renewal used PIN verification or the slot key: %X", command)
		}
	}
	if writes == 0 {
		t.Fatal("certificate renewal did not issue PUT DATA")
	}
}
