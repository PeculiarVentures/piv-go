package main

import (
	"bytes"
	"crypto"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"math/big"
	"os"
	"strings"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/emulator/catalog"
	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/internal/cli/app"
)

func TestSafeNetRetiredCertificateCLILifecycle(t *testing.T) {
	const slot, neighbor = "95", "94"
	const neighborArtifact = "certificate-synthetic@1"
	device := newFusionTestDevice(t, func(image *catalog.ImageSpec) {
		image.Cells["object-1F"] = catalog.CellSpec{ArtifactID: neighborArtifact}
	})
	fixture, ok := catalog.Builtin().Artifact(neighborArtifact)
	if !ok {
		t.Fatal("missing synthetic certificate")
	}
	key := newFusionImportKey(t, nil, 2048)
	seedFusionCertificateKey(t, device, slot, "rsa2048", key)
	first := newFusionCertificateDER(t, key, 1)
	renewed := newFusionCertificateDER(t, key, 2)
	mismatch := newFusionCertificateDER(t, newFusionImportKey(t, elliptic.P256(), 0), 3)
	const wrongManagementKeyEnv = "PIV_TEST_WRONG_CERT_MANAGEMENT_KEY"
	t.Setenv(wrongManagementKeyEnv, strings.Repeat("ab", 16))

	for _, tc := range []struct {
		name, code string
		args       []string
		input      []byte
		stored     []byte
		exit       int
		auth       int
		changed    bool
		dryRun     bool
	}{
		{name: "install", args: []string{"import", "0x95", "-", "--mgm-env", fusionImportMGMEnv}, input: first, stored: first, auth: 1, changed: true},
		{name: "same certificate", args: []string{"import", slot, "-", "--mgm-stdin"}, input: first, stored: first},
		{name: "mismatch with raw flag", args: []string{"import", slot, "-", "--raw-cert", "--mgm-stdin"}, input: mismatch, stored: first, exit: 6, code: "certificate-key-mismatch"},
		{name: "YubiKey fallback flag", args: []string{"import", slot, "-", "--trust-installed-cert-key", "--mgm-stdin"}, input: renewed, stored: first, exit: 1, code: "usage-error"},
		{name: "delete preview", args: []string{"delete", slot, "--dry-run", "--mgm-stdin"}, stored: first, dryRun: true},
		{name: "delete without confirmation", args: []string{"delete", slot, "--mgm-stdin"}, stored: first, exit: 6, code: "operation-refused"},
		{name: "wrong management key", args: []string{"import", slot, "-", "--mgm-env", wrongManagementKeyEnv}, input: renewed, stored: first, exit: 6, code: "operation-refused", auth: 1},
		{name: "renew", args: []string{"import", slot, "-", "--mgm-env", fusionImportMGMEnv}, input: renewed, stored: renewed, auth: 1, changed: true},
		{name: "delete", args: []string{"delete", slot, "--yes", "--mgm-env", fusionImportMGMEnv}, auth: 1, changed: true},
		{name: "already deleted", args: []string{"delete", slot, "--mgm-stdin"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			eventsBefore := len(device.Events())
			cli, stdout, stderr, card := fusionImportTestCLI(t, device, "", tc.input)
			args := append([]string{"cert", "--trace", "all", "--json", "--non-interactive"}, tc.args...)
			err := executeCLI(cli, args...)
			if tc.exit != 0 {
				assertFusionImportError(t, err, stdout, tc.exit, tc.code, "")
			} else {
				if err != nil {
					t.Fatalf("cert %s: %v, output %s", tc.args[0], err, stdout)
				}
				result := decodeFusionCommand[app.MutationResult](t, stdout, "cert-"+tc.args[0])
				if result.Changed != tc.changed || result.DryRun != tc.dryRun || (result.Plan != nil) != tc.dryRun {
					t.Fatalf("cert %s result = %+v", tc.args[0], result)
				}
			}
			txs := 2 // Reader selection and certificate preflight.
			if tc.name == "YubiKey fallback flag" {
				txs--
			}
			if tc.auth > 0 {
				txs++
				assertFusionImportTrace(t, card, stderr.String())
			}
			assertFusionImportTransactions(t, card, txs)
			assertFusionImportCommands(t, device.Events()[eventsBefore:], tc.auth, tc.changed)
			assertFusionCertificateTrace(t, stdout.String(), stderr.String(), first, renewed, mismatch)
			assertFusionCertificateExport(t, device, slot, tc.stored)
		})
	}
	assertFusionCertificateExport(t, device, neighbor, fixture.Data)
	if state := showFusionSlot(t, device, slot); state.FusionContainerState != adapters.SlotStatePresent || state.CertPresent || state.PublicKeySource != adapters.PublicKeySourceStoredTemplate {
		t.Fatalf("certificate deletion left slot state %+v", state)
	}
	assertFusionPublicKeyExport(t, device, slot, key.Public())
}

func TestSafeNetCertificateCLIRefusesUnconfirmedSharedStorage(t *testing.T) {
	for _, slot := range []string{"82", "9c"} {
		t.Run(slot, func(t *testing.T) {
			device := newFusionTestDevice(t, func(image *catalog.ImageSpec) { delete(image.Cells, "label") })
			key := newFusionImportKey(t, elliptic.P256(), 0)
			seedFusionCertificateKey(t, device, slot, "p256", key)
			der := newFusionCertificateDER(t, key, 1)
			eventsBefore := len(device.Events())

			// The certificate consumes stdin, leaving no management credential.
			cli, stdout, stderr, card := fusionImportTestCLI(t, device, "", der)
			err := executeCLI(cli, "cert", "import", slot, "-", "--json", "--trace", "off", "--mgm-stdin")
			assertFusionImportError(t, err, stdout, 4, "unsupported-capability", adapters.ErrCertificateKeyStorageUnavailable.Error())
			if stderr.Len() != 0 {
				t.Fatalf("refused certificate import prompted for input: %q", stderr)
			}
			assertFusionImportTransactions(t, card, 2)
			assertFusionImportCommands(t, device.Events()[eventsBefore:], 0, false)
			assertFusionCertificateExport(t, device, slot, nil)
			assertFusionPublicKeyExport(t, device, slot, key.Public())
		})
	}
}

func TestSafeNetRetiredCertificateCLIPartialFailure(t *testing.T) {
	const slot = "82"
	device := newFusionImportDevice(t)
	key := newFusionImportKey(t, elliptic.P256(), 0)
	seedFusionCertificateKey(t, device, slot, "p256", key)
	der := newFusionCertificateDER(t, key, 1)
	if err := device.InjectFault(sim.Fault{Class: sim.CommandPutDataFinal, Occurrence: 1, Point: sim.FaultDropAfterCommit}); err != nil {
		t.Fatal(err)
	}
	cli, stdout, stderr, card := fusionImportTestCLI(t, device, "", der)
	card.transportErrorDetail = "synthetic transport error: certificate " + hex.EncodeToString(der)
	err := executeCLI(cli, "cert", "import", slot, "-", "--json", "--trace", "all", "--mgm-env", fusionImportMGMEnv)
	assertFusionImportError(t, err, stdout, 7, "partial-failure", "Public storage may have changed")
	if !strings.Contains(stdout.String(), "piv cert export 82") {
		t.Fatalf("partial failure omitted the certificate readback hint: %s", stdout)
	}
	assertFusionImportTrace(t, card, stderr.String())
	assertFusionCertificateTrace(t, stdout.String(), stderr.String(), der)
	assertFusionCertificateExport(t, device, slot, der)
}

func TestSafeNetRetiredCertificateCLIGuards(t *testing.T) {
	der := newFusionCertificateDER(t, newFusionImportKey(t, elliptic.P256(), 0), 1)
	for _, tc := range []struct{ name, reader, adapter string }{
		{name: "non-Fusion SafeNet", reader: "SafeNet eToken 5110", adapter: "safenet"},
		{name: "YubiKey", reader: "YubiKey Test", adapter: "auto"},
		{name: "forced SafeNet on a generic reader", reader: "Standard Token", adapter: "safenet"},
		{name: "Fusion with standard override", adapter: "standard"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			device := newFusionImportDevice(t)
			for _, command := range [][]string{
				{"import", "82", "-", "--raw-cert", "--trust-installed-cert-key"},
				{"delete", "95", "--dry-run"},
				{"delete", "82", "--yes"},
			} {
				cli, stdout, _, card := fusionImportTestCLI(t, device, tc.reader, der)
				args := append(append([]string{"cert", "--adapter", tc.adapter, "--json"}, command...), "--mgm-stdin")
				assertFusionImportError(t, executeCLI(cli, args...), stdout, 4, "unsupported-capability", "requires a SafeNet Fusion token")
				assertFusionImportTransactions(t, card, 1)
			}
			for _, event := range device.Events() {
				if event.Class != "" && event.Class != sim.CommandSelect {
					t.Fatalf("rejected certificate mutation reached %s", event.Class)
				}
			}
		})
	}
	for _, slot := range []string{"81", "96", "f9"} {
		for _, command := range [][]string{{"import", slot, "-"}, {"delete", slot, "--yes"}} {
			device := newFusionImportDevice(t)
			cli, stdout, _, card := fusionImportTestCLI(t, device, "", nil)
			assertFusionImportError(t, executeCLI(cli, append([]string{"cert", "--json"}, command...)...), stdout, 1, "usage-error", "slot")
			assertFusionImportTransactions(t, card, 0)
		}
	}
}

func seedFusionCertificateKey(t *testing.T, device *sim.Device, slot, algorithm string, key crypto.Signer) {
	t.Helper()
	cli, stdout, _, _ := fusionImportTestCLI(t, device, "", marshalFusionImportKey(t, key))
	if err := executeCLI(cli, "key", "import", slot, "--alg", algorithm, "--in", "-", "--mgm-env", fusionImportMGMEnv, "--json"); err != nil {
		t.Fatalf("seed private key in slot %s: %v, output %s", slot, err, stdout)
	}
}

func newFusionCertificateDER(t *testing.T, key crypto.Signer, serial int64) []byte {
	t.Helper()
	template := &x509.Certificate{SerialNumber: big.NewInt(serial)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func assertFusionCertificateExport(t *testing.T, device *sim.Device, slot string, der []byte) {
	t.Helper()
	cli, stdout, _, _ := fusionImportTestCLI(t, device, "", nil)
	err := executeCLI(cli, "cert", "export", slot, "--format", "der", "--json")
	if der == nil {
		assertFusionImportError(t, err, stdout, 5, "not-found", "")
		return
	}
	if err != nil {
		t.Fatalf("export certificate in slot %s: %v, output %s", slot, err, stdout)
	}
	result := decodeFusionCommand[app.ArtifactResult](t, stdout, "cert-export")
	if result.Data != base64.StdEncoding.EncodeToString(der) {
		t.Fatalf("exported certificate in slot %s differs from expected DER", slot)
	}
}

func assertFusionPublicKeyExport(t *testing.T, device *sim.Device, slot string, key crypto.PublicKey) {
	t.Helper()
	cli, stdout, _, _ := fusionImportTestCLI(t, device, "", nil)
	if err := executeCLI(cli, "key", "public", slot, "--format", "der"); err != nil {
		t.Fatalf("export preserved public key: %v", err)
	}
	publicDER, err := x509.MarshalPKIXPublicKey(key)
	if err != nil || !bytes.Equal(stdout.Bytes(), publicDER) {
		t.Fatalf("exported public key differs from the imported key (%v)", err)
	}
}

func assertFusionCertificateTrace(t *testing.T, output, trace string, certificates ...[]byte) {
	t.Helper()
	if !strings.Contains(trace, "APDU") {
		t.Fatal("expected an APDU trace on stderr")
	}
	compact := strings.ReplaceAll(strings.ToLower(output+trace), " ", "")
	if strings.Contains(compact, os.Getenv(fusionImportMGMEnv)) {
		t.Fatal("certificate command exposed the management key")
	}
	for _, der := range certificates {
		if strings.Contains(output+trace, base64.StdEncoding.EncodeToString(der)) {
			t.Fatal("certificate command exposed base64 certificate data")
		}
		// Account for chained writes and GET RESPONSE fragments.
		for i := 0; i+16 <= len(der); i += 16 {
			if strings.Contains(compact, hex.EncodeToString(der[i:i+16])) {
				t.Fatal("certificate command exposed an APDU certificate fragment")
			}
		}
	}
}
