//go:build darwin || linux

package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/internal/cli/app"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestVirtualCardModels(t *testing.T) {
	physical := &forbiddenPhysicalFactory{}
	targets := app.NewTargetResolver(physical, nil, nil, nil)
	cli, stdout, stderr := newTestCLI(t, targets, bytes.NewReader(nil))
	if err := executeCLI(cli, "sim", "models", "--json"); err != nil || stderr.Len() != 0 {
		t.Fatalf("list models: %v (%s)", err, stderr)
	}
	var result struct{ Models []sim.ModelInfo }
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	var ids []string
	var fusionRSA2048 bool
	classes := make(map[string]bool)
	for _, model := range result.Models {
		ids = append(ids, model.ID)
		if model.ReaderName == "" || model.AdapterKey == "" || len(model.ATR) == 0 || len(model.Sources) == 0 {
			t.Fatalf("model %s omitted metadata or sources: %+v", model.ID, model)
		}
		for _, source := range model.Sources {
			if source.Behavior == "" || source.Ref == "" {
				t.Fatalf("model %s has an incomplete behavior source: %+v", model.ID, source)
			}
			classes[source.Kind] = true
			if model.ID == "safenet-fusion-4.00" && source.Kind == "synthetic" && strings.Contains(source.Behavior, "RSA-2048 generation") {
				fusionRSA2048 = true
			}
		}
	}
	want := []string{
		"safenet-fusion-4.00", "yubikey-4-4.2.8", "yubikey-5c-nfc-5.4.3",
		"yubikey-5c-nfc-5.7.3", "yubikey-5c-nfc-5.7.4", "yubikey-neo-3.4.9",
	}
	if !slices.Equal(ids, want) {
		t.Fatalf("model IDs = %v, want %v", ids, want)
	}
	if len(classes) != 3 || !classes["hardware"] || !classes["derived"] || !classes["synthetic"] || !fusionRSA2048 {
		t.Fatalf("missing source classifications or Fusion RSA-2048 qualification: %+v", result.Models)
	}
	cli, stdout, stderr = newTestCLI(t, targets, bytes.NewReader(nil))
	if err := executeCLI(cli, "sim", "models"); err != nil || stderr.Len() != 0 {
		t.Fatalf("list models as text: %v (%s)", err, stderr)
	}
	for _, id := range want {
		if !strings.Contains(stdout.String(), id+"\t") {
			t.Fatalf("missing %s in text model listing", id)
		}
	}
	if calls := physical.calls.Load(); calls != 0 {
		t.Fatalf("model listing reached the physical backend %d times", calls)
	}
}

func TestVirtualCardCreateFromSpec(t *testing.T) {
	const (
		model  = "yubikey-5c-nfc-5.7.4"
		object = "53055F34020102"
		pin    = "F!x029"
		puk    = "X!y20939"
		mgm    = "01623445672879ADD0102030C9ABCDEF1020304050607080"
	)
	root := t.TempDir()
	cards := filepath.Join(root, "cards")
	file := filepath.Join(root, "card.json")
	if err := os.WriteFile(file, []byte(`{
		"model":"`+model+`", "serial":12345678,
		"slots":{"9c":{"key":"p256","syntheticCertificate":true}},
		"objects":{"5fc102":"`+object+`"}, "retries":{"pin":{"left":1}}
	}`), 0600); err != nil {
		t.Fatal(err)
	}
	physical := &forbiddenPhysicalFactory{}
	targets := app.NewTargetResolver(physical, nil, nil, nil)
	run := func(input string, args ...string) []byte {
		t.Helper()
		cli, stdout, stderr := newTestCLI(t, targets, bytes.NewReader([]byte(input)))
		if err := executeCLI(cli, append(args, "--json")...); err != nil {
			t.Fatalf("%v: %v (%s) %s", args, err, stdout, stderr)
		}
		if !json.Valid(stdout.Bytes()) {
			t.Fatalf("%v: invalid JSON: %s", args, stdout)
		}
		for _, secret := range []string{pin, puk, mgm} {
			if strings.Contains(stdout.String()+stderr.String(), secret) {
				t.Fatal("command printed a prompted credential")
			}
		}
		return stdout.Bytes()
	}
	created := run("", "sim", "create", "--store", cards, "--id", "factory", "--from", file)
	var info sim.Info
	if err := json.Unmarshal(created, &info); err != nil || info.Model != model || info.Serial != 12345678 || info.Counters["pin"].Left != 1 || info.Counters["pin"].Limit != 3 {
		t.Fatalf("create from specification = %+v (%v)", info, err)
	}
	target := []string{"--sim-store", cards, "--sim-id", "factory"}
	var diagnostic struct{ Result app.ObjectReadResult }
	read := run("", append(target, "diag", "object", "read", "5fc102")...)
	if err := json.Unmarshal(read, &diagnostic); err != nil || diagnostic.Result.Data != object {
		t.Fatalf("object read = %s (%v)", read, err)
	}
	var cert struct{ Result app.ArtifactResult }
	exported := run("", append(target, "cert", "export", "9c", "--format", "der")...)
	if err := json.Unmarshal(exported, &cert); err != nil || cert.Result.Format != "der" {
		t.Fatalf("certificate export = %s (%v)", exported, err)
	}
	der, err := base64.StdEncoding.DecodeString(cert.Result.Data)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if key, ok := parsed.PublicKey.(*ecdsa.PublicKey); !ok || key.Curve.Params().BitSize != 256 {
		t.Fatal("synthetic certificate does not contain a P-256 key")
	}
	factory, err := sim.FactoryCredentials(model)
	if err != nil {
		t.Fatal(err)
	}
	run(factory.PIN()+"\n", append(target, "pin", "verify", "--pin-stdin")...)

	run(pin+"\n"+puk+"\n"+mgm+"\n", "sim", "create", "--store", cards, "--id", "prompted", "--from", file, "--prompt", "--non-interactive")
	prompted := []string{"--sim-store", cards, "--sim-id", "prompted"}
	run(pin+"\n", append(prompted, "pin", "verify", "--pin-stdin")...)
	run(mgm+"\n", append(prompted, "key", "generate", "9a", "--alg", "p256", "--mgm-stdin")...)
	if calls := physical.calls.Load(); calls != 0 {
		t.Fatalf("specification commands reached the physical backend %d times", calls)
	}
}

func TestVirtualCardCreateRejectsInvalidSpec(t *testing.T) {
	const (
		model  = "yubikey-neo-3.4.9"
		valid  = `{"model":"` + model + `"}`
		marker = "private-spec-marker"
	)
	root := t.TempDir()
	cards := filepath.Join(root, "cards")
	physical := &forbiddenPhysicalFactory{}
	targets := app.NewTargetResolver(physical, nil, nil, nil)
	largeSpec := sim.Spec{Model: "safenet-fusion-4.00", Objects: make(map[uint][]byte)}
	largeObject := iso7816.EncodeTLV(0x53, bytes.Repeat([]byte{0x42}, 16<<10-4))
	for _, tag := range []uint{piv.ObjectCertPIVAuth, piv.ObjectCertDigitalSig, piv.ObjectCertKeyMgmt, piv.ObjectCertCardAuth} {
		largeSpec.Objects[tag] = largeObject
	}
	for i := range 20 {
		largeSpec.Objects[piv.ObjectCertRetiredKeyMgmtBase+uint(i)] = largeObject
	}
	largeSpecJSON, err := json.Marshal(largeSpec)
	if err != nil || len(largeSpecJSON) >= store.MaxStateBytes {
		t.Fatalf("fixture must fit the --from input limit, got %d bytes (%v)", len(largeSpecJSON), err)
	}
	for _, tc := range []struct {
		name, payload string
		flags         []string
		exit          int
		diagnostic    string
	}{
		{name: "neither source", exit: 1},
		{name: "both sources", payload: valid, flags: []string{"--model", model}, exit: 1},
		{name: "unknown model", flags: []string{"--model", marker, "--prompt"}, exit: 1},
		{name: "missing file", flags: []string{"--from", filepath.Join(root, marker)}, exit: 8},
		{name: "credentials", payload: `{"model":"` + model + `","credentials":{"pin":"` + marker + `"}}`, exit: 1},
		{name: "private key", payload: `{"model":"` + model + `","slots":{"9c":{"privateKey":"` + marker + `"}}}`, exit: 1},
		{name: "empty slot", payload: `{"model":"` + model + `","slots":{"9a":{}}}`, exit: 1, diagnostic: "must specify a key or certificate"},
		{name: "missing retries left", payload: `{"model":"` + model + `","retries":{"pin":{"max":5}}}`, exit: 1, diagnostic: "pin retry counter requires left"},
		{name: "Fusion RSA-1024", payload: `{"model":"safenet-fusion-4.00","slots":{"9a":{"key":"rsa1024"}}}`, exit: 1, diagnostic: "does not support seeding RSA-1024"},
		{name: "duplicate model", payload: `{"model":"` + model + `","model":"` + marker + `"}`, exit: 1},
		{name: "duplicate object ID", payload: `{"model":"` + model + `","objects":{"5FC102":"5300","5fc102":"5300"}}`, exit: 1},
		{name: "extra JSON", payload: valid + ` {"model":"` + marker + `"}`, exit: 1},
		{name: "large file", payload: valid + strings.Repeat(" ", store.MaxStateBytes), exit: 1},
		{name: "large snapshot", payload: string(largeSpecJSON), exit: 1, diagnostic: "exceeds the snapshot size limit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := []string{"sim", "create", "--store", cards, "--id", "invalid", "--json"}
			if tc.payload != "" {
				file := filepath.Join(t.TempDir(), marker+".json")
				if err := os.WriteFile(file, []byte(tc.payload), 0600); err != nil {
					t.Fatal(err)
				}
				args = append(args, "--from", file)
			}
			cli, stdout, stderr := newTestCLI(t, targets, bytes.NewReader(nil))
			var exitErr *app.ExitError
			if err := executeCLI(cli, append(args, tc.flags...)...); !errors.As(err, &exitErr) || exitErr.Code != tc.exit {
				t.Fatalf("exit = %v, want %d (%s %s)", err, tc.exit, stdout, stderr)
			}
			if !json.Valid(stdout.Bytes()) || stderr.Len() != 0 || strings.Contains(stdout.String(), marker) {
				t.Fatalf("unexpected specification diagnostics: %s %s", stdout, stderr)
			}
			if tc.name == "unknown model" && (!strings.Contains(stdout.String(), "available models") || !strings.Contains(stdout.String(), model)) {
				t.Fatal("unknown model error did not list available models")
			}
			if tc.diagnostic != "" && !strings.Contains(stdout.String(), tc.diagnostic) {
				t.Fatalf("specification diagnostic = %s, want %q", stdout, tc.diagnostic)
			}
		})
	}
	cli, stdout, _ := newTestCLI(t, targets, bytes.NewReader(nil))
	if err := executeCLI(cli, "sim", "list", "--store", cards, "--json"); err != nil {
		t.Fatal(err)
	}
	var ids []string
	if err := json.Unmarshal(stdout.Bytes(), &ids); err != nil || len(ids) != 0 {
		t.Fatalf("invalid specification published a card: %s (%v)", stdout, err)
	}
	if calls := physical.calls.Load(); calls != 0 {
		t.Fatalf("invalid specifications reached the physical backend %d times", calls)
	}
}
