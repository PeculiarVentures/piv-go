package catalog_test

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/PeculiarVentures/piv-go/emulator/catalog"
	"github.com/PeculiarVentures/piv-go/iso7816"
)

func TestYubiKey5Catalog(t *testing.T) {
	cat := catalog.Builtin()
	for _, tt := range []struct {
		name    string
		version catalog.Version
	}{
		{"yubikey5c-nfc-5-4-3", catalog.Version{5, 4, 3}},
		{"yubikey5c-nfc-5-7-3", catalog.Version{5, 7, 3}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			image, err := cat.Image(tt.name + "-public@1")
			if err != nil {
				t.Fatal(err)
			}
			if image.ProfileID != tt.name+"@1" || len(image.Cells) != 2 ||
				image.Cells["chuid"].ArtifactID != "chuid-synthetic@1" ||
				image.Cells["slot9c-cert"].ArtifactID != "certificate-synthetic@1" {
				t.Fatalf("unexpected image %v", image)
			}
			p, ok := cat.Profile(image.ProfileID)
			if !ok || p.Firmware == nil || *p.Firmware != tt.version || p.PIVVersion == nil || *p.PIVVersion != tt.version {
				t.Fatalf("unexpected profile versions for %s", image.ProfileID)
			}
			if p.ManagementKeyBytes != 24 || p.MGM != (catalog.RetryInfo{}) || p.PIN.Default != 3 || p.PUK.Default != 3 {
				t.Fatalf("unexpected credential configuration for %s", image.ProfileID)
			}
			for slot := 0x82; slot <= 0x95; slot++ {
				cert := p.Cells[fmt.Sprintf("slot%02x-cert", slot)]
				key := p.Cells[fmt.Sprintf("slot%02x-key", slot)]
				if cert.Format != catalog.FormatPIV53 || !cert.AcceptsCertificateDER || key.Format != catalog.FormatPIV53 || key.AcceptsCertificateDER {
					t.Fatalf("unexpected retired slot %02X bindings", slot)
				}
			}
			image.Retries.MGM = &catalog.RetryInit{Max: 1, Left: 1}
			if err := cat.Validate(image); err == nil || !strings.Contains(err.Error(), "Retries.MGM") {
				t.Fatalf("native management retry override was accepted: %v", err)
			}
		})
	}
}

func TestValidateRejectsOversizedEncodedImage(t *testing.T) {
	cat := catalog.Builtin()
	image, err := cat.Image("fusion-public@1")
	if err != nil {
		t.Fatal(err)
	}
	profile, ok := cat.Profile(image.ProfileID)
	if !ok {
		t.Fatal("missing Fusion profile")
	}
	image.Cells = make(map[string]catalog.CellSpec)
	for name, cell := range profile.Cells {
		if cell.Format == catalog.FormatPIV53 && len(image.Cells) < 24 {
			data := iso7816.EncodeTLV(0x53, bytes.Repeat([]byte{0x42}, cell.MaxSize-4))
			image.Cells[name] = catalog.CellSpec{Format: catalog.FormatPIV53, Data: data}
		}
	}
	if len(image.Cells) != 24 {
		t.Fatal("need 24 public fixture cells")
	}
	if err := cat.Validate(image); err == nil || !strings.Contains(err.Error(), "encoded image exceeds") {
		t.Fatalf("expected encoded size validation, got %v", err)
	}
}

func TestCatalogImagesAreIndependent(t *testing.T) {
	cat := catalog.Builtin()
	for _, info := range cat.Images() {
		image, err := cat.Image(info.ID)
		if err != nil {
			t.Fatal(err)
		}
		if err := cat.Validate(image); err != nil {
			t.Fatalf("%s: %v", info.ID, err)
		}
	}
	fusion, err := cat.Image("fusion-public@1")
	if err != nil {
		t.Fatal(err)
	}
	neo, err := cat.Image("neo-public@1")
	if err != nil {
		t.Fatal(err)
	}
	chuidID := fusion.Cells["chuid"].ArtifactID
	if chuidID == "" || neo.Cells["chuid"].ArtifactID != chuidID {
		t.Fatal("profiles must share a CHUID artifact")
	}
	artifact, ok := cat.Artifact(chuidID)
	if !ok || len(artifact.Data) == 0 {
		t.Fatal("shared CHUID bytes are missing")
	}
	original := bytes.Clone(artifact.Data)
	artifact.Data[0] ^= 0xff
	again, _ := cat.Artifact(chuidID)
	if !bytes.Equal(original, again.Data) {
		t.Fatal("changing artifact bytes affected a subsequent lookup")
	}

	fusion.Cells["label"].Data[0] = 0
	delete(fusion.Cells, "chuid")
	another, err := cat.Image("fusion-public@1")
	if err != nil {
		t.Fatal(err)
	}
	if label := string(another.Cells["label"].Data); label != "eToken Fusion NFC PIV" || another.Cells["chuid"].ArtifactID != chuidID {
		t.Fatal("changing one image affected a subsequent lookup")
	}
	p, _ := cat.Profile(fusion.ProfileID)
	p.ATR[0] = 0
	delete(p.Cells, "chuid")
	p, _ = cat.Profile(fusion.ProfileID)
	if p.ATR[0] == 0 || p.Cells["chuid"].Format != catalog.FormatPIV53 {
		t.Fatal("changing one profile description affected a subsequent lookup")
	}
}

func TestValidateImageOverrides(t *testing.T) {
	cat := catalog.Builtin()
	tests := []struct {
		name string
		edit func(*catalog.ImageSpec)
		part string
	}{
		{"unknown cell", func(i *catalog.ImageSpec) {
			i.Cells["invalid"] = catalog.CellSpec{Format: catalog.FormatAbsent}
		}, "Cells"},
		{"missing artifact", func(i *catalog.ImageSpec) {
			i.Cells["chuid"] = catalog.CellSpec{ArtifactID: "missing@1"}
		}, "chuid"},
		{"wrong format", func(i *catalog.ImageSpec) {
			i.Cells["label"] = catalog.CellSpec{ArtifactID: "certificate-synthetic@1"}
		}, "label"},
		{"invalid DER", func(i *catalog.ImageSpec) {
			i.Cells["slot9c-cert"] = catalog.CellSpec{Format: catalog.FormatCertificateDER, Data: []byte("private-bytes")}
		}, "slot9c-cert"},
		{"malformed TLV", func(i *catalog.ImageSpec) {
			i.Cells["chuid"] = catalog.CellSpec{Format: catalog.FormatPIV53, Data: []byte{0x53, 0x81, 0x00}}
		}, "chuid"},
		{"oversized object", func(i *catalog.ImageSpec) {
			i.Cells["label"] = catalog.CellSpec{Format: catalog.FormatRaw, Data: bytes.Repeat([]byte{'a'}, 257)}
		}, "label"},
		{"nonempty absent", func(i *catalog.ImageSpec) {
			i.Cells["chuid"] = catalog.CellSpec{Format: catalog.FormatAbsent, Data: []byte{}}
		}, "chuid"},
		{"retries outside bounds", func(i *catalog.ImageSpec) {
			i.Retries.PIN = &catalog.RetryInit{Max: 1, Left: 2}
		}, "PIN"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			image, err := cat.Image("fusion-public@1")
			if err != nil {
				t.Fatal(err)
			}
			test.edit(&image)
			err = catalog.Validate(image)
			if err == nil || !strings.Contains(err.Error(), test.part) || strings.Contains(err.Error(), "private-bytes") {
				t.Fatalf("validation error for %q = %v", test.part, err)
			}
		})
	}
	image, err := cat.Image("neo-public@1")
	if err != nil {
		t.Fatal(err)
	}
	image.Retries.PIN = &catalog.RetryInit{Max: 1, Left: 0}
	image.Cells["chuid"] = catalog.CellSpec{Format: catalog.FormatMalformed, Data: []byte{0x53}}
	image.Cells["slot9a-cert"] = catalog.CellSpec{Format: catalog.FormatPIV53, Data: []byte{0x53, 0x00}}
	if err := catalog.Validate(image); err != nil {
		t.Fatal(err)
	}
	image.Retries.PUK = &catalog.RetryInit{Max: 1, Left: 1}
	if err := catalog.Validate(image); err == nil {
		t.Fatal("unsupported PUK counter was accepted")
	}
}
