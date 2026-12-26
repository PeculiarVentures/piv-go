package sim_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/slots"
	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/simtest"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestSpecJSONSeedsCard(t *testing.T) {
	der := testArtifact(t, "certificate.der")
	input := fmt.Sprintf(`{
		"model":%q,"serial":12345678,
		"slots":{"9a":{"key":"p256"},"9c":{"key":"p256","syntheticCertificate":true},"9d":{"certificate":%q}},
		"objects":{"5fc102":"5300"},
		"retries":{"pin":{"left":1},"puk":{"max":5,"left":0}}
	}`, yubiKey574Model, hex.EncodeToString(der))
	var spec sim.Spec
	if err := json.Unmarshal([]byte(input), &spec); err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	var roundTrip sim.Spec
	if err := json.Unmarshal(encoded, &roundTrip); err != nil || !reflect.DeepEqual(roundTrip, spec) {
		t.Fatalf("Spec JSON round trip: %v", err)
	}
	device := simtest.New(t, roundTrip)
	info := device.Info()
	if info.Model != yubiKey574Model || info.Serial != 12345678 ||
		info.Counters["pin"].Limit != 3 || info.Counters["pin"].Left != 1 ||
		info.Counters["puk"].Limit != 5 || !info.Counters["puk"].Blocked {
		t.Fatalf("initial card identity or counters: %+v", info)
	}
	client, rt, _ := selectTestCard(t, device)
	if got := testReadObject(t, client, piv.ObjectCHUID); !bytes.Equal(got, []byte{0x53, 0x00}) {
		t.Fatalf("seeded CHUID = %X, want a present empty object", got)
	}
	for _, check := range []struct {
		slot      piv.Slot
		key, cert adapters.SlotState
	}{
		{piv.SlotAuthentication, adapters.SlotStatePresent, adapters.SlotStateAbsent},
		{piv.SlotSignature, adapters.SlotStatePresent, adapters.SlotStatePresent},
		{piv.SlotKeyManagement, adapters.SlotStateAbsent, adapters.SlotStatePresent},
	} {
		desc, err := slots.DescribeSlot(rt, check.slot)
		if err != nil || desc.KeyState != check.key || desc.CertState != check.cert {
			t.Fatalf("seeded slot %s = %+v, %v", check.slot, desc, err)
		}
	}
	if got, err := client.ReadCertificate(piv.SlotKeyManagement); err != nil || !bytes.Equal(got, der) {
		t.Fatalf("supplied DER differs from the seeded certificate: %v", err)
	}
	generatedDER, err := client.ReadCertificate(piv.SlotSignature)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(generatedDER)
	if err != nil {
		t.Fatal(err)
	}
	key, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("synthetic certificate public key = %T, want ECDSA", cert.PublicKey)
	}
	kit, err := sim.FactoryCredentials(info.Model)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.VerifyPIN(kit.PIN()); err != nil {
		t.Fatal(err)
	}
	assertP256Signature(t, client, piv.SlotSignature, key, sha256.Sum256([]byte("Spec synthetic certificate")))
}

func TestSpecJSONRejectsUnexpectedInput(t *testing.T) {
	for _, tc := range []struct{ name, input string }{
		{"missing model", `{}`},
		{"top-level array", `[]`},
		{"trailing value", `{"model":"yubikey-neo-3.4.9"} {}`},
		{"case alias", `{"Model":"yubikey-neo-3.4.9"}`},
		{"duplicate model", `{"model":"yubikey-neo-3.4.9","model":"yubikey-neo-3.4.9"}`},
		{"PIN field", `{"model":"yubikey-neo-3.4.9","pin":"private-marker"}`},
		{"management key field", `{"model":"yubikey-neo-3.4.9","retries":{"mgm":{"key":"private-marker"}}}`},
		{"private key field", `{"model":"yubikey-neo-3.4.9","slots":{"9a":{"privateKey":"private-marker"}}}`},
		{"numeric overflow", `{"model":"yubikey-neo-3.4.9","serial":4294967296}`},
		{"null", `{"model":"yubikey-neo-3.4.9","serial":null}`},
		{"invalid algorithm", `{"model":"yubikey-neo-3.4.9","slots":{"9a":{"key":"private-marker"}}}`},
		{"bad slot reference", `{"model":"yubikey-neo-3.4.9","slots":{"0x9a":{}}}`},
		{"duplicate slot alias", `{"model":"yubikey-neo-3.4.9","slots":{"9a":{"key":"p256"},"9A":{"key":"p256"}}}`},
		{"empty slot", `{"model":"yubikey-neo-3.4.9","slots":{"9a":{}}}`},
		{"false synthetic certificate without key", `{"model":"yubikey-neo-3.4.9","slots":{"9a":{"syntheticCertificate":false}}}`},
		{"duplicate object alias", `{"model":"yubikey-neo-3.4.9","objects":{"5fc102":"5300","5FC102":"5300"}}`},
		{"bad object hex", `{"model":"yubikey-neo-3.4.9","objects":{"5fc102":"xx"}}`},
		{"duplicate retry", `{"model":"yubikey-neo-3.4.9","retries":{"pin":{"left":1,"left":0}}}`},
		{"missing PIN retries left", `{"model":"safenet-fusion-4.00","retries":{"pin":{"max":5}}}`},
		{"missing PUK retries left", `{"model":"safenet-fusion-4.00","retries":{"puk":{}}}`},
		{"missing management retries left", `{"model":"safenet-fusion-4.00","retries":{"mgm":{"max":16}}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var spec sim.Spec
			err := json.Unmarshal([]byte(tc.input), &spec)
			if err == nil || strings.Contains(err.Error(), "private-marker") {
				t.Fatalf("decoding unexpected Spec input: %v", err)
			}
		})
	}
}

func TestCreateRejectsIncompatibleSpecs(t *testing.T) {
	for _, tc := range []struct {
		name string
		spec sim.Spec
	}{
		{"legacy model ID", sim.Spec{Model: "neo-public@1"}},
		{"unsupported slot algorithm", sim.Spec{Model: neoModel, Slots: map[piv.Slot]sim.Slot{
			piv.SlotAuthentication: {Key: piv.AlgEd25519},
		}}},
		{"empty slot", sim.Spec{Model: neoModel, Slots: map[piv.Slot]sim.Slot{
			piv.SlotAuthentication: {},
		}}},
		{"Fusion RSA-1024 key", sim.Spec{Model: fusionModel, Slots: map[piv.Slot]sim.Slot{
			piv.SlotAuthentication: {Key: piv.AlgRSA1024},
		}}},
		{"Fusion RSA-1024 key and synthetic certificate", sim.Spec{Model: fusionModel, Slots: map[piv.Slot]sim.Slot{
			piv.SlotSignature: {Key: piv.AlgRSA1024, SyntheticCertificate: true},
		}}},
		{"unsupported slot", sim.Spec{Model: neoModel, Slots: map[piv.Slot]sim.Slot{
			piv.Slot(0x96): {Key: piv.AlgECCP256},
		}}},
		{"synthetic certificate without key", sim.Spec{Model: neoModel, Slots: map[piv.Slot]sim.Slot{
			piv.SlotAuthentication: {SyntheticCertificate: true},
		}}},
		{"X25519 synthetic certificate", sim.Spec{Model: yubiKey574Model, Slots: map[piv.Slot]sim.Slot{
			piv.SlotKeyManagement: {Key: piv.AlgX25519, SyntheticCertificate: true},
		}}},
		{"invalid DER", sim.Spec{Model: neoModel, Slots: map[piv.Slot]sim.Slot{
			piv.SlotAuthentication: {Certificate: []byte("invalid")},
		}}},
		{"unknown object", sim.Spec{Model: fusionModel, Objects: map[uint][]byte{0x5fc1fe: {0x53, 0x00}}}},
		{"malformed object", sim.Spec{Model: fusionModel, Objects: map[uint][]byte{piv.ObjectCHUID: {0x53, 0x01}}}},
		{"duplicate Fusion alias", sim.Spec{Model: fusionModel, Objects: map[uint][]byte{
			piv.ObjectCHUID: {0x53, 0x00}, 0xfff302: {0x53, 0x00},
		}}},
		{"unavailable counter", sim.Spec{Model: yubiKey574Model, Retries: sim.Retries{MGM: &sim.Retry{Left: 1}}}},
		{"remaining retries above maximum", sim.Spec{Model: yubiKey574Model, Retries: sim.Retries{PIN: &sim.Retry{Max: 3, Left: 4}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := store.NewMemory()
			device, err := sim.Create(t.Context(), repo, "validation", tc.spec, nil)
			if device != nil {
				_ = device.Close()
			}
			if err == nil || device != nil {
				t.Fatalf("incompatible Spec returned device %v with error %v", device, err)
			}
			createCardFromSpec(t, repo, "validation", sim.Spec{Model: neoModel})
		})
	}
}

func TestCreateRejectsOversizedSnapshot(t *testing.T) {
	spec := sim.Spec{Model: fusionModel, Objects: make(map[uint][]byte)}
	largeObject := iso7816.EncodeTLV(0x53, bytes.Repeat([]byte{0x42}, 16<<10-4))
	for _, tag := range []uint{piv.ObjectCertPIVAuth, piv.ObjectCertDigitalSig, piv.ObjectCertKeyMgmt, piv.ObjectCertCardAuth} {
		spec.Objects[tag] = largeObject
	}
	for i := range 20 {
		spec.Objects[piv.ObjectCertRetiredKeyMgmtBase+uint(i)] = largeObject
	}
	// Each object fits its cell, but two base64-encoded copies exceed the
	// snapshot size limit once initial and current state are serialized.
	repo := store.NewMemory()
	const id = "oversized"
	device, err := sim.Create(t.Context(), repo, id, spec, nil)
	if device != nil {
		_ = device.Close()
	}
	if device != nil || err == nil || errors.Is(err, store.ErrCorrupt) ||
		!strings.Contains(err.Error(), "exceeds the snapshot size limit") {
		t.Fatalf("creation with oversized contents returned %v (%v)", device, err)
	}
	delete(spec.Objects, piv.ObjectCertCardAuth)
	createCardFromSpec(t, repo, id, spec)
}

func TestModelsAndSources(t *testing.T) {
	want := []string{fusionModel, yubiKey4Model, yubiKey543Model, yubiKey573Model, yubiKey574Model, neoModel}
	models := sim.Models()
	var got []string
	for _, listed := range models {
		got = append(got, listed.ID)
		model, ok := sim.LookupModel(listed.ID)
		if !ok || !reflect.DeepEqual(listed, model) || len(model.ATR) == 0 ||
			model.ReaderName == "" || model.AdapterKey == "" || len(model.Sources) == 0 {
			t.Fatalf("incomplete model information for %s", listed.ID)
		}
		for _, source := range model.Sources {
			if source.Kind != "hardware" && source.Kind != "derived" && source.Kind != "synthetic" ||
				source.Ref == "" || source.Behavior == "" {
				t.Fatalf("invalid source for %s: %+v", model.ID, source)
			}
		}
		model.ATR[0] = 0
		model.Sources[0].Ref = ""
		fresh, _ := sim.LookupModel(listed.ID)
		if !reflect.DeepEqual(listed, fresh) {
			t.Fatalf("editing returned information updated stored model %s", model.ID)
		}
	}
	if !slices.Equal(got, want) {
		t.Fatalf("model IDs = %v, want %v", got, want)
	}
	fusion := models[0]
	if fusion.Firmware != nil {
		t.Fatalf("Fusion reported an unmeasured firmware version %v", *fusion.Firmware)
	}
	checks := []struct{ kind, hardwareResult, alg string }{
		{"hardware", "6A80", "RSA-1024"},
		{"hardware", "6A80", "P-384"},
		{"hardware", "83", "RSA-3072"},
		{"synthetic", "lost their replies", "RSA-2048"},
	}
	for _, check := range checks {
		if !slices.ContainsFunc(fusion.Sources, func(source sim.Source) bool {
			return source.Kind == check.kind && strings.Contains(source.Behavior, check.alg) && strings.Contains(source.Behavior, check.hardwareResult)
		}) {
			t.Errorf("missing %s evidence for %s", check.kind, check.alg)
		}
	}
	if unknown, ok := sim.LookupModel("yubikey-5c-nfc-6.0.0"); ok {
		t.Fatalf("unknown firmware resolved to %s", unknown.ID)
	}
	_, err := sim.Create(t.Context(), store.NewMemory(), "unknown", sim.Spec{Model: "yubikey-5c-nfc-6.0.0"}, nil)
	if err == nil || !strings.Contains(err.Error(), strings.Join(want, ", ")) {
		t.Fatalf("unknown firmware error did not list available models: %v", err)
	}
}

func TestSpecCanOmitModelObject(t *testing.T) {
	card := simtest.New(t, sim.Spec{Model: fusionModel, Objects: map[uint][]byte{0x5fff12: nil}})
	_, client := simtest.Connect(t, card)
	for _, tag := range []uint{0x5fff12, 0xfff355} {
		if _, err := client.GetData(tag); !iso7816.IsStatus(err, iso7816.SwFileNotFound) {
			t.Fatalf("omitted label object %X: %v", tag, err)
		}
	}
}
