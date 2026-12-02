package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters/safenet"
	"github.com/PeculiarVentures/piv-go/emulator"
	"github.com/PeculiarVentures/piv-go/internal/cli/app"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestSafeNetCertImportRepairsOldMirrorWithMatchingStandardCertificate(t *testing.T) {
	const reader = "SafeNet eToken Fusion"
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(29)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "cert.der")
	if err := os.WriteFile(path, der, 0o600); err != nil {
		t.Fatal(err)
	}
	card := safenet.NewDeleteKeyEmulatorCard()
	standardQuery := iso7816.EncodeTLV(0x5C, []byte{0x5F, 0xC1, 0x0A})
	mirrorQuery := iso7816.EncodeTLV(0x5C, []byte{0xFF, 0xF3, 0x0A})
	certificateFields := append(iso7816.EncodeTLV(0x70, der), 0x71, 0x01, 0x00, 0xFE, 0x00)
	standard := iso7816.EncodeTLV(0x53, certificateFields)
	point, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	keyTemplate := iso7816.EncodeTLV(0x7F49, iso7816.EncodeTLV(0x86, point))
	mirror := iso7816.EncodeTLV(0x53, append(bytes.Clone(certificateFields), keyTemplate...))
	card.RegisterINSHandler(0xCB, func(_ *emulator.Card, raw []byte) ([]byte, error) {
		command, err := iso7816.ParseCommand(raw)
		if err != nil {
			return nil, err
		}
		switch {
		case bytes.Equal(command.Data, standardQuery):
			return emulator.BuildSuccessResponse(standard), nil
		case bytes.Equal(command.Data, mirrorQuery):
			return emulator.BuildSuccessResponse(mirror), nil
		case bytes.Equal(command.Data, iso7816.EncodeTLV(0x5C, []byte{0x5F, 0xFF, 0x12})):
			return emulator.BuildResponse(nil, iso7816.SwFileNotFound), nil
		default:
			return nil, fmt.Errorf("unexpected GET DATA object %X", command.Data)
		}
	})
	card.RegisterINSHandler(0xDB, func(_ *emulator.Card, raw []byte) ([]byte, error) {
		command, err := iso7816.ParseCommand(raw)
		if err != nil {
			return nil, err
		}
		object, found := bytes.CutPrefix(command.Data, mirrorQuery)
		if !found || command.Cla != 0 {
			return nil, fmt.Errorf("the matching certificate must only update the mirror")
		}
		mirror = object
		return emulator.BuildSuccessResponse(nil), nil
	})
	targets := app.NewTargetResolver(fakeCardContextFactory{
		builders: map[string]func() piv.Card{reader: func() piv.Card { return card }},
	}, nil, bytes.NewReader(nil), io.Discard)
	const env = "PIV_TEST_CERT_MANAGEMENT_KEY"
	for _, changed := range []bool{true, false} {
		credential := ""
		if changed {
			credential = "01020304050607080102030405060708"
		}
		t.Setenv(env, credential)
		cli, stdout, stderr := newTestCLI(t, targets, bytes.NewReader(nil))
		card.TransmittedCommands = nil
		if err := executeCLI(cli, "cert", "import", "9c", path, "--reader", reader, "--non-interactive", "--json", "--mgm-env", env); err != nil {
			t.Fatalf("cert import (expected changed=%t): %v, %s%s", changed, err, stdout, stderr)
		}
		var envelope commandEnvelope
		var result app.MutationResult
		if err := json.Unmarshal(stdout.Bytes(), &envelope); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(envelope.Result, &result); err != nil || result.Changed != changed {
			t.Fatalf("cert import returned %+v, %v, want changed=%t", result, err, changed)
		}
		var auth, puts int
		for _, command := range card.TransmittedCommands {
			switch command[1] {
			case 0x87:
				auth++
			case 0xDB:
				puts++
			}
		}
		if changed && (auth != 2 || puts != 1) || !changed && (auth != 0 || puts != 0) {
			t.Fatalf("cert import exchanged %d authentication and %d PUT DATA APDUs (expected changed=%t)", auth, puts, changed)
		}
	}
}
