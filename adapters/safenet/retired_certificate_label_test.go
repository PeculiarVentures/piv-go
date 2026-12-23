package safenet

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestFusionRetiredCertificatePairedTemplatesRequireKnownLabel(t *testing.T) {
	der, renewal, independent, key := retiredCertificateTestMaterial(t)
	foreign, _, _, _ := retiredCertificateTestMaterial(t)
	recovered, err := piv.EncodeRecoveredPublicKeyTemplateObject(piv.AlgECCP256, key)
	if err != nil {
		t.Fatal(err)
	}
	target := retiredCertificateTestTarget(t, 0x82)
	for _, label := range []struct {
		name, value string
		known       bool
	}{
		{name: "missing"},
		{name: "unknown", value: "Unrecognized Fusion token"},
		{name: "eToken Fusion", value: "eToken Fusion NFC PIV", known: true},
		{name: "Token Fusion", value: "Token Fusion NFC PIV", known: true},
	} {
		t.Run(label.name, func(t *testing.T) {
			for _, template := range []struct {
				name    string
				data    []byte
				aliased bool
				recover bool
			}{
				{name: "template in independent objects", data: independent},
				{name: "template in shared storage", data: independent, aliased: true},
				{name: "recovered template in shared storage", data: recovered, aliased: true, recover: true},
			} {
				t.Run(template.name, func(t *testing.T) {
					objects := map[uint][]byte{target.standardTag: template.data}
					aliases := map[uint]uint{}
					if template.aliased {
						aliases[target.mirrorTag] = target.standardTag
					} else {
						objects[target.mirrorTag] = template.data
					}
					if label.value != "" {
						objects[0x5FFF12] = iso7816.EncodeTLV(0x53, append([]byte{0x80, 0, 0x11, 1, byte(len(label.value))}, label.value...))
					}
					var fail uint
					card, _, writes := safeNetCertificateMutationCardWithAliases(t, objects, &fail, aliases)
					var trace bytes.Buffer
					session := retiredCertificateTestSession(piv.WithAPDULogger(card, piv.NewWriterAPDULogger(&trace, nil)))
					a := NewAdapter()
					defer func() {
						if trace.Len() != 0 {
							t.Fatalf("managed certificate operations logged %d APDU trace bytes", trace.Len())
						}
					}()
					if template.recover {
						objects[target.standardTag] = buildCertificateObject(der)
						if err := a.DeleteCertificate(session, target.slot); err != nil {
							t.Fatalf("recover key before testing re-installation: %v", err)
						}
						if !slices.Equal(*writes, []uint{target.mirrorTag}) || !bytes.Equal(objects[target.standardTag], recovered) {
							t.Fatalf("recovery writes = %X, expected shared recovered template", *writes)
						}
						*writes, card.TransmittedCommands = nil, nil
						enqueueManagementAuthenticate(card)
					}
					for _, action := range []func(*adapters.Session, piv.Slot, []byte) (bool, error){a.CertificateChangeNeeded, a.ApplyCertificateChange} {
						if changed, err := action(session, target.slot, foreign); changed || !errors.Is(err, adapters.ErrCertificateKeyMismatch) {
							t.Fatalf("mismatched key = %t, %v", changed, err)
						}
					}
					for _, raw := range card.TransmittedCommands {
						if isReadObject(raw, 0x5FFF12) {
							t.Fatal("looked up the label before rejecting a mismatched key")
						}
					}
					requireNoSafeNetCertificateWrite(t, card)

					var want error
					if !label.known {
						want = adapters.ErrCertificateKeyStorageUnavailable
					}
					if needed, err := a.CertificateChangeNeeded(session, target.slot, der); needed != label.known || !errors.Is(err, want) {
						t.Fatalf("preview = %t, %v, expected %t, %v", needed, err, label.known, want)
					}
					requireNoSafeNetCertificateWrite(t, card)
					if changed, err := a.ApplyCertificateChange(session, target.slot, der); changed != label.known || !errors.Is(err, want) {
						t.Fatalf("apply = %t, %v, expected %t, %v", changed, err, label.known, want)
					}
					if !label.known {
						requireNoSafeNetCertificateWrite(t, card)
						if len(*writes) != 0 || !bytes.Equal(objects[target.standardTag], template.data) {
							t.Fatal("label rejection changed the standard object")
						}
						return
					}
					card.TransmittedCommands = nil
					if changed, err := a.ApplyCertificateChange(session, target.slot, der); changed || err != nil {
						t.Fatalf("identical re-import = %t, %v", changed, err)
					}
					requireNoSafeNetCertificateWrite(t, card)
					enqueueManagementAuthenticate(card)
					if changed, err := a.ApplyCertificateChange(session, target.slot, renewal); !changed || err != nil {
						t.Fatalf("renewal = %t, %v", changed, err)
					}
					if !slices.Equal(*writes, []uint{target.standardTag, target.standardTag}) ||
						!bytes.Equal(objects[target.standardTag], buildCertificateObject(renewal)) {
						t.Fatalf("install and renewal writes = %X", *writes)
					}
					if !template.aliased && !bytes.Equal(objects[target.mirrorTag], template.data) {
						t.Fatal("install or renewal replaced the independent mirror template")
					}
				})
			}
		})
	}
}

func TestFusionRetiredCertificateSingleViewAndIdenticalTemplatePairNeedNoLabel(t *testing.T) {
	der, renewal, template, _ := retiredCertificateTestMaterial(t)
	target := retiredCertificateTestTarget(t, 0x83)
	fields, _, err := iso7816.ParseTLV(template)
	if err != nil {
		t.Fatal(err)
	}
	mixed := iso7816.EncodeTLV(0x53, append(iso7816.EncodeTLV(0x70, der), fields.Value...))
	for _, tc := range []struct {
		name             string
		standard, mirror []byte
		alias            bool
		want             []uint
	}{
		{name: "standard only", standard: template, want: []uint{target.mirrorTag, target.standardTag}},
		{name: "mirror only", mirror: template, want: []uint{target.standardTag}},
		{name: "same installed DER with both template views", standard: mixed, alias: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			objects := map[uint][]byte{}
			if tc.standard != nil {
				objects[target.standardTag] = tc.standard
			}
			if tc.mirror != nil {
				objects[target.mirrorTag] = tc.mirror
			}
			aliases := map[uint]uint{}
			if tc.alias {
				aliases[target.mirrorTag] = target.standardTag
			}
			var fail uint
			card, _, writes := safeNetCertificateMutationCardWithAliases(t, objects, &fail, aliases)
			session := retiredCertificateTestSession(card)
			a := NewAdapter()
			if needed, err := a.CertificateChangeNeeded(session, target.slot, der); needed != (len(tc.want) > 0) || err != nil {
				t.Fatalf("preview = %t, %v", needed, err)
			}
			requireNoSafeNetCertificateWrite(t, card)
			if changed, err := a.ApplyCertificateChange(session, target.slot, der); changed != (len(tc.want) > 0) || err != nil {
				t.Fatalf("apply = %t, %v", changed, err)
			}
			if !slices.Equal(*writes, tc.want) {
				t.Fatalf("writes = %X, want %X", *writes, tc.want)
			}
			for _, raw := range card.TransmittedCommands {
				if isReadObject(raw, 0x5FFF12) {
					t.Fatal("looked up the label without an ambiguous template replacement")
				}
			}
			if tc.alias {
				if changed, err := a.ApplyCertificateChange(session, target.slot, renewal); changed || !errors.Is(err, adapters.ErrCertificateKeyStorageUnavailable) {
					t.Fatalf("renewal of mixed object without a label = %t, %v", changed, err)
				}
				requireNoSafeNetCertificateWrite(t, card)
			}
		})
	}
}
