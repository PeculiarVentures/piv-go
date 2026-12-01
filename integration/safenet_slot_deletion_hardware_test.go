//go:build hardware

package integration_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"fmt"
	"math/big"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/safenet"
	"github.com/PeculiarVentures/piv-go/emulator"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/pcsc"
	"github.com/PeculiarVentures/piv-go/piv"
)

// TestSafeNetSlotDeletion replaces and deletes keys in a disposable 9C slot.
// It checks the same hardware serial in every transaction and stops on the
// first failure, including a PIN or management authentication error.
func TestSafeNetSlotDeletion(t *testing.T) {
	if os.Getenv("PIV_TEST_ALLOW_SAFENET_SLOT_DELETION") != "1" {
		t.Skip("set PIV_TEST_ALLOW_SAFENET_SLOT_DELETION=1 for a disposable SafeNet Fusion 9C slot")
	}
	reader, serial := os.Getenv("PIV_TEST_READER"), os.Getenv("PIV_TEST_SERIAL")
	firmware := os.Getenv("PIV_TEST_DEVICE_FIRMWARE")
	serialBytes, serialErr := hex.DecodeString(serial)
	if reader == "" || firmware == "" || serialErr != nil || len(serialBytes) == 0 {
		t.Fatal("exact reader, hexadecimal SafeNet hardware serial and firmware are required")
	}
	if os.Getenv("PIV_TEST_ADAPTER") != "safenet" ||
		!strings.EqualFold(os.Getenv("PIV_TEST_SLOT"), "9c") {
		t.Fatal("select PIV_TEST_ADAPTER=safenet and PIV_TEST_SLOT=9c explicitly")
	}
	managementKey, keyErr := hex.DecodeString(os.Getenv("PIV_TEST_MANAGEMENT_KEY"))
	algorithm, algorithmErr := strconv.ParseUint(os.Getenv("PIV_TEST_MANAGEMENT_ALGORITHM"), 16, 8)
	keyLengths := map[byte]int{piv.AlgAES128: 16, piv.AlgAES192: 24, piv.AlgAES256: 32}
	keyLength, validAlgorithm := keyLengths[byte(algorithm)]
	if keyErr != nil || algorithmErr != nil || !validAlgorithm || len(managementKey) != keyLength {
		t.Fatal("provide a hexadecimal management key and the matching AES algorithm")
	}
	defer clear(managementKey)
	pin := os.Getenv("PIV_TEST_PIN")
	if len(pin) == 0 || len(pin) > 8 {
		t.Fatal("provide the disposable card's PIV PIN (up to 8 bytes)")
	}
	adapter := safenet.NewAdapter()
	const slot = piv.SlotSignature
	const mirrorTag = 0xFFF30A
	standardTag, err := piv.ObjectIDForSlot(slot)
	if err != nil {
		t.Fatal(err)
	}
	otherStandardTag, err := piv.ObjectIDForSlot(piv.SlotAuthentication)
	if err != nil {
		t.Fatal(err)
	}
	otherTags := [...]uint{otherStandardTag, 0xFFF305}
	var otherBefore [len(otherTags)][]byte
	t.Logf("adapter=SafeNet Fusion declared firmware=%s reader=%s slot=%s", firmware, reader, slot)
	withSession := func(operation func(*adapters.Session)) {
		t.Helper()
		ctx, err := pcsc.NewContext()
		if err != nil {
			t.Fatal(err)
		}
		defer ctx.Release()
		card, err := ctx.Connect(reader)
		if err != nil {
			t.Fatal(err)
		}
		defer card.Close()
		session := adapters.NewSession(piv.NewClient(card), adapters.WithReaderName(reader),
			adapters.WithManagementCredentials(byte(algorithm), managementKey))
		if err := withVerifiedLifecycleSession(session, adapter, serial, operation); err != nil {
			t.Fatal(err)
		}
	}
	withSession(func(s *adapters.Session) {
		for i, tag := range otherTags {
			otherBefore[i] = safeNetDeletionReadObject(t, s.Client, tag)
		}
	})
	issuer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, operation := range []struct {
		name string
		run  func(*adapters.Session, piv.Slot) error
	}{
		{"key delete", adapter.DeleteKey},
		{"slot reset", adapter.ResetSlot},
	} {
		var original *ecdsa.PublicKey
		var challenge [32]byte
		if _, err := rand.Read(challenge[:]); err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(challenge[:])
		withSession(func(s *adapters.Session) {
			if err := s.Client.VerifyPIN(pin); err != nil {
				t.Fatalf("verify PIN before generating a disposable key: %v", err)
			}
			key, err := adapter.GenerateKey(s, slot, piv.AlgECCP256, 0, 0)
			if err != nil {
				t.Fatalf("generate disposable key: %v", err)
			}
			var ok bool
			original, ok = key.(*ecdsa.PublicKey)
			if !ok {
				t.Fatalf("expected a P-256 key, got %T", key)
			}
			now := time.Now()
			template := &x509.Certificate{
				SerialNumber: big.NewInt(31),
				Subject:      pkix.Name{CommonName: "piv-go SafeNet slot deletion test"},
				NotBefore:    now.Add(-time.Hour),
				NotAfter:     now.Add(time.Hour),
			}
			der, err := x509.CreateCertificate(rand.Reader, template, template, original, issuer)
			if err != nil {
				t.Fatal(err)
			}
			if err := adapter.PutCertificate(s, slot, der); err != nil {
				t.Fatalf("install matching certificate: %v", err)
			}
		})
		withSession(func(s *adapters.Session) {
			if err := s.Client.VerifyPIN(pin); err != nil {
				t.Fatalf("verify PIN before checking the original key: %v", err)
			}
			signature, err := s.Client.SignECDSA(piv.AlgECCP256, slot, original, digest[:])
			if err != nil || !ecdsa.VerifyASN1(original, digest[:], signature) {
				t.Fatalf("original key did not produce a matching signature: %v", err)
			}
			if len(safeNetDeletionReadObject(t, s.Client, standardTag)) == 0 ||
				len(safeNetDeletionReadObject(t, s.Client, mirrorTag)) == 0 {
				t.Fatal("expected a populated standard certificate and mirror before deletion")
			}
			if err := operation.run(s, slot); err != nil {
				t.Fatalf("%s: %v", operation.name, err)
			}
		})
		if _, err := rand.Read(challenge[:]); err != nil {
			t.Fatal(err)
		}
		digest = sha256.Sum256(challenge[:])
		withSession(func(s *adapters.Session) {
			if err := s.Client.VerifyPIN(pin); err != nil {
				t.Fatalf("verify PIN before checking that signing fails: %v", err)
			}
			_, signingErr := s.Client.SignECDSA(piv.AlgECCP256, slot, original, digest[:])
			status, err := verifySafeNetDeletedSlot(s.Client, signingErr, standardTag, mirrorTag)
			if err != nil {
				t.Fatalf("%s: %v", operation.name, err)
			}
			if status == iso7816.SwIncorrectP1P2 {
				t.Logf("%s: FF900C confirms empty 9C (80=FF, 9D=00)", operation.name)
			}
			result, err := adapter.DeleteKeyWithResult(s, slot)
			if err != nil || result.Strategy != adapters.KeyDeletionVendorReset ||
				result.Outcome != adapters.KeyDeletionPhysical {
				t.Fatalf("%s: repeat vendor reset: result=%+v, err=%v", operation.name, result, err)
			}
			t.Logf("%s: original key absent (signing status %04X), public objects cleared, repeat acknowledged", operation.name, status)
		})
		withSession(func(s *adapters.Session) {
			for _, tag := range []uint{standardTag, mirrorTag} {
				if len(safeNetDeletionReadObject(t, s.Client, tag)) != 0 {
					t.Fatalf("%s: object %06X reappeared after the repeat", operation.name, tag)
				}
			}
			for i, tag := range otherTags {
				if !bytes.Equal(safeNetDeletionReadObject(t, s.Client, tag), otherBefore[i]) {
					t.Fatalf("%s: unrelated 9A object %06X changed", operation.name, tag)
				}
			}
		})
	}
}

func verifySafeNetDeletedSlot(client *piv.Client, signingErr error, standardTag, mirrorTag uint) (uint16, error) {
	status, _ := iso7816.StatusWordFromError(signingErr)
	switch status {
	case iso7816.SwFileNotFound, iso7816.SwReferencedDataNotFound, iso7816.SwIncorrectP1P2:
	default:
		return status, fmt.Errorf("expected a confirmed missing-key status for signing after reconnect: %v", signingErr)
	}
	for _, tag := range []uint{standardTag, mirrorTag} {
		data, err := readSafeNetDeletionObject(client, tag)
		if err != nil {
			return status, err
		}
		if len(data) != 0 {
			return status, fmt.Errorf("object %06X survived deletion", tag)
		}
	}
	if status == iso7816.SwIncorrectP1P2 {
		if err := verifySafeNetEmpty9CMetadata(client); err != nil {
			return status, fmt.Errorf("signing returned 6A86: %w", err)
		}
	}
	return status, nil
}

func verifySafeNetEmpty9CMetadata(client *piv.Client) error {
	resp, err := client.Execute(&iso7816.Command{
		Cla: 0x01, Ins: 0xA4, P1: 0x04,
		Data: []byte{0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x02, 0x00},
		Le:   -1,
	})
	if err == nil {
		err = resp.Err()
	}
	if err != nil {
		return fmt.Errorf("select SafeNet Admin: %w", err)
	}

	resp, err = client.Execute(&iso7816.Command{
		Cla: 0x81, Ins: 0xCB, P1: 0x3F, P2: 0xFF,
		Data: []byte{0x4D, 0x03, 0xFF, 0x90, 0x0C}, Le: 256,
	})
	if err == nil {
		err = resp.Err()
	}
	if err != nil {
		return fmt.Errorf("read SafeNet 9C metadata FF900C: %w", err)
	}
	fields, err := iso7816.ParseAllTLV(resp.Data)
	if err != nil {
		return fmt.Errorf("decode SafeNet 9C metadata FF900C: %w", err)
	}
	var algorithm, state []byte
	for _, field := range fields {
		switch field.Tag {
		case 0x80:
			algorithm = append(algorithm, field.Value...)
		case 0x9D:
			state = append(state, field.Value...)
		}
	}
	if !bytes.Equal(algorithm, []byte{0xFF}) || !bytes.Equal(state, []byte{0x00}) {
		return fmt.Errorf("FF900C does not confirm empty 9C (80=%X, 9D=%X; want 80=FF, 9D=00)", algorithm, state)
	}
	return nil
}

func safeNetDeletionReadObject(t *testing.T, client *piv.Client, tag uint) []byte {
	t.Helper()
	data, err := readSafeNetDeletionObject(client, tag)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func readSafeNetDeletionObject(client *piv.Client, tag uint) ([]byte, error) {
	data, err := client.GetData(tag)
	if iso7816.IsStatus(err, iso7816.SwFileNotFound) || iso7816.IsStatus(err, iso7816.SwReferencedDataNotFound) {
		return nil, nil
	}
	// Fusion also reports 6A80 for a missing object at these four tags.
	switch tag {
	case piv.ObjectCertPIVAuth, piv.ObjectCertDigitalSig, 0xFFF305, 0xFFF30A:
		if iso7816.IsStatus(err, iso7816.SwWrongData) {
			return nil, nil
		}
	}
	if err != nil {
		return nil, fmt.Errorf("read object %06X: %w", tag, err)
	}
	if bytes.Equal(data, []byte{0x53, 0x00}) {
		return nil, nil
	}
	return data, nil
}

func TestSafeNetDeletedSlotEvidence(t *testing.T) {
	const standardTag = piv.ObjectCertDigitalSig
	const mirrorTag = 0xFFF30A
	standardRead := []byte{0x00, 0xCB, 0x3F, 0xFF, 0x05, 0x5C, 0x03, 0x5F, 0xC1, 0x0A, 0x00}
	mirrorRead := []byte{0x00, 0xCB, 0x3F, 0xFF, 0x05, 0x5C, 0x03, 0xFF, 0xF3, 0x0A, 0x00}
	adminSelect := []byte{0x01, 0xA4, 0x04, 0x00, 0x0B, 0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x02, 0x00}
	metadataRead := []byte{0x81, 0xCB, 0x3F, 0xFF, 0x05, 0x4D, 0x03, 0xFF, 0x90, 0x0C, 0x00}
	emptyMetadata, err := hex.DecodeString("E216A00E8C06EB0606020200A104E105050083019C8A01039902FFFF9C02FFFF8001FF9D0100")
	if err != nil {
		t.Fatal(err)
	}
	populated := []byte{0x53, 0x03, 0x70, 0x01, 0x01}
	for _, tc := range []struct {
		name                       string
		signingStatus              uint16
		standard, mirror, metadata []byte
		wantError                  string
		wantMetadataRead           bool
	}{
		{name: "empty Fusion 9C", signingStatus: iso7816.SwIncorrectP1P2, metadata: emptyMetadata, wantMetadataRead: true},
		{name: "standard still populated", signingStatus: iso7816.SwIncorrectP1P2, standard: populated, metadata: emptyMetadata, wantError: "5FC10A survived"},
		{name: "mirror still populated", signingStatus: iso7816.SwIncorrectP1P2, mirror: populated, metadata: emptyMetadata, wantError: "FFF30A survived"},
		{name: "algorithm still assigned", signingStatus: iso7816.SwIncorrectP1P2, metadata: []byte{0x80, 0x01, 0x11, 0x9D, 0x01, 0x00}, wantError: "80=11", wantMetadataRead: true},
		{name: "nonempty key state", signingStatus: iso7816.SwIncorrectP1P2, metadata: []byte{0x80, 0x01, 0xFF, 0x9D, 0x01, 0x55}, wantError: "9D=55", wantMetadataRead: true},
		{name: "key state missing", signingStatus: iso7816.SwIncorrectP1P2, metadata: []byte{0x80, 0x01, 0xFF}, wantError: "does not confirm empty", wantMetadataRead: true},
		{name: "metadata unavailable", signingStatus: iso7816.SwIncorrectP1P2, wantError: "read SafeNet 9C metadata", wantMetadataRead: true},
		{name: "file not found", signingStatus: iso7816.SwFileNotFound},
		{name: "referenced data not found", signingStatus: iso7816.SwReferencedDataNotFound},
		{name: "security status not satisfied", signingStatus: iso7816.SwSecurityNotSatisfied, wantError: "expected a confirmed missing-key status"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := emulator.NewCard()
			for _, exchange := range []struct {
				command, data []byte
				missing       uint16
			}{
				{standardRead, tc.standard, iso7816.SwWrongData},
				{mirrorRead, tc.mirror, iso7816.SwWrongData},
				{adminSelect, nil, iso7816.SwSuccess},
				{metadataRead, tc.metadata, iso7816.SwFileNotFound},
			} {
				card.RegisterPrefixHandler(exchange.command, func(_ *emulator.Card, _ []byte) ([]byte, error) {
					if exchange.data == nil {
						return emulator.BuildResponse(nil, exchange.missing), nil
					}
					return emulator.BuildSuccessResponse(exchange.data), nil
				})
			}
			got, err := verifySafeNetDeletedSlot(piv.NewClient(card), iso7816.StatusError(tc.signingStatus), standardTag, mirrorTag)
			if got != tc.signingStatus {
				t.Fatalf("signing status = %04X, want %04X", got, tc.signingStatus)
			}
			if tc.wantError == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.wantError) {
				t.Fatalf("verification error = %v, want %q", err, tc.wantError)
			}
			commands := card.TransmittedCommands
			didReadMetadata := len(commands) == 4 && bytes.Equal(commands[2], adminSelect) && bytes.Equal(commands[3], metadataRead)
			if didReadMetadata != tc.wantMetadataRead {
				t.Fatalf("commands = % X, want metadata read %t", commands, tc.wantMetadataRead)
			}
		})
	}
}
