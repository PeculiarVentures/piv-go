package adapters_test

import (
	"bytes"
	"compress/gzip"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"sync"
	"testing"
	"time"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/safenet"
	"github.com/PeculiarVentures/piv-go/adapters/yubikey"
	"github.com/PeculiarVentures/piv-go/emulator"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

// lifecycleCard models persistent storage independently of clients/sessions.
// Its strict object routing catches duplicate reads and certificate extensions.
type lifecycleCard struct {
	card                  *emulator.Card
	objects               map[uint][]byte
	key, next             *ecdsa.PrivateKey
	native, neo, fusion   bool
	omitNativePublic      bool
	pivVersion            []byte
	readError, writeError map[uint]error
	reads                 map[uint]int
	beforeRead            func(uint)
	chain                 []byte
	keyError              error
	keyErrorAfterApply    bool
	persistError          error
}

func newLifecycleCard(t *testing.T, native, neo, fusion bool) *lifecycleCard {
	t.Helper()
	s := &lifecycleCard{card: emulator.NewCard(), objects: map[uint][]byte{}, native: native, neo: neo, fusion: fusion, readError: map[uint]error{}, writeError: map[uint]error{}, reads: map[uint]int{}}
	s.card.RegisterHandler(func([]byte) bool { return true }, func(_ *emulator.Card, raw []byte) ([]byte, error) {
		c, err := iso7816.ParseCommand(raw)
		if err != nil {
			return nil, err
		}
		success := func(data []byte) ([]byte, error) { return emulator.BuildSuccessResponse(data), nil }
		switch c.Ins {
		case 0xA4:
			return success(nil)
		case 0xFD:
			if s.neo {
				return success([]byte{1, 0, 4})
			}
			if len(s.pivVersion) != 0 {
				return success(s.pivVersion)
			}
			return success([]byte{5, 4, 3})
		case 0xF7:
			if !s.native {
				return emulator.BuildResponse(nil, iso7816.SwInsNotSupported), nil
			}
			if s.key == nil {
				return emulator.BuildResponse(nil, iso7816.SwReferencedDataNotFound), nil
			}
			data := append(iso7816.EncodeTLV(1, []byte{piv.AlgECCP256}), iso7816.EncodeTLV(2, []byte{0, 0})...)
			if s.omitNativePublic {
				return success(data)
			}
			point, _ := s.key.PublicKey.Bytes()
			return success(append(data, iso7816.EncodeTLV(4, iso7816.EncodeTLV(0x86, point))...))
		case 0x87:
			if c.P2 != byte(piv.SlotManagement) {
				return nil, fmt.Errorf("unexpected signing")
			}
			outer, _ := iso7816.ParseAllTLV(c.Data)
			inner, _ := iso7816.ParseAllTLV(outer[0].Value)
			if iso7816.FindTag(inner, 0x81) != nil {
				size := 8
				if s.fusion {
					size = 16
				}
				return success(iso7816.EncodeTLV(0x7C, iso7816.EncodeTLV(0x81, bytes.Repeat([]byte{0x10}, size))))
			}
			return success(nil)
		case 0xCB:
			if len(c.Data) == 0 {
				return success([]byte{0x76, '4', '.', '0', '0'})
			}
			fields, err := iso7816.ParseAllTLV(c.Data)
			if err != nil {
				return nil, err
			}
			if fields[0].Tag == 0x4D { // qualified SafeNet generation metadata
				return success([]byte{0x8A, 1, 5, 0x80, 1, piv.AlgECCP256, 0x9D, 1, 0x55})
			}
			tag := objectID(fields[0].Value)
			if s.beforeRead != nil {
				s.beforeRead(tag)
			}
			s.reads[tag]++
			if err := s.readError[tag]; err != nil {
				return nil, err
			}
			if data, ok := s.objects[tag]; ok {
				return success(data)
			}
			sw := iso7816.SwFileNotFound
			if s.fusion {
				sw = iso7816.SwWrongData
			}
			return emulator.BuildResponse(nil, sw), nil
		case 0xDB:
			s.chain = append(s.chain, c.Data...)
			if c.Cla == 0x10 {
				return success(nil)
			}
			fields, err := iso7816.ParseAllTLV(s.chain)
			s.chain = nil
			if err != nil {
				return nil, err
			}
			tag := objectID(fields[0].Value)
			if s.neo && tag&0xFFFF00 == 0x5FFF00 {
				return emulator.BuildResponse(nil, iso7816.SwFileNotFound), nil
			}
			if err := s.writeError[tag]; err != nil {
				return nil, err
			}
			if fields[1].Tag == 0x53 && len(fields[1].Value) != 0 && s.persistError != nil {
				return nil, s.persistError
			}
			if fields[1].Tag != 0x53 {
				return success(nil)
			} // SafeNet curve preparation
			s.objects[tag] = iso7816.EncodeTLV(0x53, fields[1].Value)
			return success(nil)
		case 0x47, 0xFE:
			if s.keyError == nil || s.keyErrorAfterApply {
				s.key = s.next
			}
			if s.keyError != nil {
				return nil, s.keyError
			}
			if c.Ins == 0xFE {
				return success(nil)
			}
			point, _ := s.key.PublicKey.Bytes()
			return success(iso7816.EncodeTLV(0x7F49, iso7816.EncodeTLV(0x86, point)))
		}
		return emulator.BuildResponse(nil, iso7816.SwInsNotSupported), nil
	})
	return s
}

func objectID(data []byte) (tag uint) {
	for _, b := range data {
		tag = tag<<8 | uint(b)
	}
	return
}

func lifecycleKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func lifecycleCert(t *testing.T, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	template := &x509.Certificate{SerialNumber: big.NewInt(29), Subject: pkix.Name{CommonName: "Lifecycle"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func (s *lifecycleCard) session() *adapters.Session {
	algorithm := piv.Alg3DES
	key := bytes.Repeat([]byte{1, 2, 3, 4, 5, 6, 7, 8}, 3)
	if s.fusion {
		algorithm = piv.AlgAES128
		key = key[:16]
	}
	return adapters.NewSession(piv.NewClient(s.card), adapters.WithManagementCredentials(algorithm, key))
}

func TestManagedPublicKeyLifecycle(t *testing.T) {
	for _, profile := range []struct {
		name                string
		version             []byte
		native, neo, fusion bool
	}{
		{"NEO-PIV1.0.4", []byte{1, 0, 4}, false, true, false},
		{"YubiKey4-4.2.8", []byte{4, 2, 8}, false, false, false},
		{"YubiKey5-5.2.7-no-metadata", []byte{5, 2, 7}, false, false, false},
		{"YubiKey5-5.4.3-metadata", []byte{5, 4, 3}, true, false, false},
		{"YubiKey5-5.7.4-metadata", []byte{5, 7, 4}, true, false, false},
		{"SafeNetFusion", nil, false, false, true},
	} {
		t.Run(profile.name, func(t *testing.T) {
			s := newLifecycleCard(t, profile.native, profile.neo, profile.fusion)
			s.pivVersion = profile.version
			var adapter interface {
				adapters.CertificateAdapter
				adapters.KeyGenerationPolicyAdapter
			} = yubikey.NewAdapter()
			if profile.fusion {
				adapter = safenet.NewAdapter()
			}
			slot := piv.SlotSignature
			generate := func() crypto.PublicKey {
				s.next = lifecycleKey(t)
				key, err := adapter.GenerateKey(s.session(), slot, piv.AlgECCP256, 0, 0)
				if err != nil {
					t.Fatal(err)
				}
				return key
			}
			check := func(want crypto.PublicKey) crypto.PublicKey {
				s.reads = map[uint]int{}
				got, err := adapter.ReadPublicKey(s.session(), slot) // fresh client: reconnect
				if err != nil || !piv.PublicKeysEqual(got, want) {
					t.Fatalf("public key: %T %v", got, err)
				}
				for tag, count := range s.reads {
					if count != 1 {
						t.Fatalf("object %X read %d times", tag, count)
					}
				}
				d, err := adapter.(adapters.SlotInspector).DescribeSlot(s.session(), slot)
				if err != nil || d.PublicKeyError != nil {
					t.Fatalf("inspection: %+v %v", d, err)
				}
				if !profile.native && d.KeyState != adapters.SlotStateUnknown {
					t.Fatalf("public copy proved physical state: %+v", d)
				}
				return got
			}
			key := generate()
			check(key)
			cert := lifecycleCert(t, s.key)
			if err := adapter.PutCertificate(s.session(), slot, cert); err != nil {
				t.Fatal(err)
			}
			check(key)
			tag, _ := piv.ObjectIDForSlot(slot)
			outer, _ := iso7816.ParseAllTLV(s.objects[tag])
			fields, _ := iso7816.ParseAllTLV(outer[0].Value)
			if len(fields) != 3 || fields[0].Tag != 0x70 || fields[1].Tag != 0x71 || fields[2].Tag != 0xFE {
				t.Fatalf("nonstandard certificate object: %X", s.objects[tag])
			}
			if err := adapter.DeleteCertificate(s.session(), slot); err != nil {
				t.Fatal(err)
			}
			check(key)
			if err := adapter.PutCertificate(s.session(), slot, cert); err != nil {
				t.Fatal(err)
			}
			previous := key
			key = generate()
			reconnected := check(&s.next.PublicKey)
			if !piv.PublicKeysEqual(reconnected, key) || piv.PublicKeysEqual(reconnected, previous) {
				t.Fatal("reconnect did not resolve the newly generated key")
			}
			if der, err := adapter.ReadCertificate(s.session(), slot); der != nil || !iso7816.IsStatus(err, iso7816.SwFileNotFound) {
				t.Fatalf("expected certificate absence after replacement, got %X and %v", der, err)
			}
			if !profile.fusion {
				s.next = lifecycleKey(t)
				if err := adapter.(adapters.KeyImportAdapter).ImportKey(s.session(), slot, piv.AlgECCP256, s.next, 0, 0); err != nil {
					t.Fatal(err)
				}
				if reconnected := check(&s.next.PublicKey); piv.PublicKeysEqual(reconnected, key) {
					t.Fatal("reconnect returned the key preceding import")
				}
			}
		})
	}
}

func TestPublicKeyConflictsAndMutationPrevalidation(t *testing.T) {
	for _, profile := range []struct {
		name           string
		native, fusion bool
	}{
		{"YubiKey without metadata", false, false},
		{"YubiKey metadata without public key", true, false},
		{"SafeNet Fusion", false, true},
	} {
		t.Run(profile.name, func(t *testing.T) {
			s := newLifecycleCard(t, profile.native, false, profile.fusion)
			s.key = lifecycleKey(t)
			var adapter adapters.CertificateAdapter = yubikey.NewAdapter()
			if profile.fusion {
				adapter = safenet.NewAdapter()
			}
			slot := piv.SlotSignature
			standard, _ := piv.ObjectIDForSlot(slot)
			cert := lifecycleCert(t, s.key)
			if err := s.session().Client.PutCertificate(slot, cert); err != nil {
				t.Fatal(err)
			}
			if len(s.objects) != 1 || len(s.objects[standard]) == 0 {
				t.Fatalf("expected the standard object to be the only stored representation: %v", s.objects)
			}
			s.omitNativePublic = profile.native
			inspector := adapter.(adapters.SlotInspector)
			d, err := inspector.DescribeSlot(s.session(), slot)
			if err != nil || d.PublicKeyError != nil || d.PublicKeySource != adapters.PublicKeySourceCertificate {
				t.Fatalf("expected certificate-only state, got %+v, error %v", d, err)
			}
			if profile.native {
				if d.Metadata == nil || d.Metadata.Algorithm != adapters.KeyAlgorithmECCP256 || d.KeyState != adapters.SlotStatePresent {
					t.Fatalf("metadata must still establish the private algorithm and presence: %+v", d)
				}
			} else if d.Metadata != nil || d.KeyState != adapters.SlotStateUnknown {
				t.Fatalf("public storage proved private key state without metadata: %+v", d)
			}
			persistErr := errors.New("public template could not be stored")
			s.persistError = persistErr
			if err := adapter.DeleteCertificate(s.session(), slot); !errors.Is(err, persistErr) {
				t.Fatalf("expected failure saving certificate key, got %v", err)
			}
			if der, err := adapter.ReadCertificate(s.session(), slot); err != nil || !bytes.Equal(der, cert) {
				t.Fatalf("certificate lost after preservation failure: %v", err)
			}
			s.persistError = nil
			if err := adapter.DeleteCertificate(s.session(), slot); err != nil {
				t.Fatal(err)
			}
			d, err = inspector.DescribeSlot(s.session(), slot)
			if err != nil || d.PublicKeyError != nil || d.PublicKeySource != adapters.PublicKeySourceStoredTemplate || d.CertState != adapters.SlotStateAbsent {
				t.Fatalf("expected stored public key after certificate deletion, got %+v, error %v", d, err)
			}
			expectedSPKI, err := x509.MarshalPKIXPublicKey(&s.key.PublicKey)
			if err != nil {
				t.Fatal(err)
			}
			reconnectedKey, err := adapter.ReadPublicKey(s.session(), slot)
			if err != nil {
				t.Fatal(err)
			}
			gotSPKI, err := x509.MarshalPKIXPublicKey(reconnectedKey)
			if err != nil || !bytes.Equal(gotSPKI, expectedSPKI) {
				t.Fatalf("certificate-only recovery returned the wrong public key after reconnect: %v", err)
			}
			s.omitNativePublic = false
			wrong := lifecycleKey(t)
			badCert := lifecycleCert(t, wrong)
			before := len(s.card.TransmittedCommands)
			if err := adapter.PutCertificate(s.session(), slot, badCert); !errors.Is(err, piv.ErrPublicKeyConflict) {
				t.Fatalf("mismatched certificate: %v", err)
			}
			for _, command := range s.card.TransmittedCommands[before:] {
				if command[1] == 0xDB || command[1] == 0x87 {
					t.Fatal("prevalidation mutated/authenticated card")
				}
			}
			if err := s.session().Client.PutCertificate(slot, badCert); err != nil {
				t.Fatal(err)
			} // external tool
			d, err = inspector.DescribeSlot(s.session(), slot)
			if err != nil || !errors.Is(d.PublicKeyError, piv.ErrPublicKeyConflict) {
				t.Fatalf("conflict hidden: %+v %v", d, err)
			}
			if profile.native && (!piv.PublicKeysEqual(d.PublicKey, &s.key.PublicKey) || d.PublicKeySource != adapters.PublicKeySourceMetadata) {
				t.Fatal("native metadata must win")
			}
			if _, err := adapter.ReadPublicKey(s.session(), slot); !errors.Is(err, piv.ErrPublicKeyConflict) {
				t.Fatalf("read hid conflict: %v", err)
			}
			before = len(s.card.TransmittedCommands)
			if err := adapter.DeleteCertificate(s.session(), slot); !errors.Is(err, piv.ErrPublicKeyConflict) {
				t.Fatal(err)
			}
			for _, c := range s.card.TransmittedCommands[before:] {
				if c[1] == 0xDB {
					t.Fatal("deleted conflicting certificate")
				}
			}
			s.readError[standard] = errors.New("card disconnected")
			if _, err := adapter.ReadPublicKey(s.session(), slot); !errors.Is(err, s.readError[standard]) {
				t.Fatalf("read error hidden: %v", err)
			}
		})
	}
}

func TestDirectSafeNetPublicKeyReadSerializesWithSlotReplacement(t *testing.T) {
	const slot = piv.SlotSignature
	const mirror = 0xFFF30A
	standard, _ := piv.ObjectIDForSlot(slot)
	old, replacement := lifecycleKey(t), lifecycleKey(t)
	s := newLifecycleCard(t, false, false, true)
	session := s.session()
	standardObject := func(key *ecdsa.PrivateKey) []byte {
		return iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x70, lifecycleCert(t, key)))
	}
	oldObject, replacementObject := standardObject(old), standardObject(replacement)
	s.objects[standard], s.objects[mirror] = oldObject, oldObject

	firstRead, resumeRead := make(chan struct{}), make(chan struct{})
	var pause sync.Once
	s.beforeRead = func(tag uint) {
		if !s.card.InTransaction {
			t.Error("direct SDK read ran outside a card transaction")
		}
		if tag == standard {
			pause.Do(func() {
				close(firstRead)
				<-resumeRead
			})
		}
	}
	adapter := safenet.NewAdapter()
	readerDone := make(chan error, 1)
	go func() {
		key, err := adapter.ReadPublicKey(session, slot)
		if err == nil && !piv.PublicKeysEqual(key, &old.PublicKey) {
			err = fmt.Errorf("direct read returned a different key")
		}
		readerDone <- err
	}()
	<-firstRead
	writerStarted, writerDone := make(chan struct{}), make(chan error, 1)
	go func() {
		close(writerStarted)
		writerDone <- session.WithTransaction(func(*adapters.Session) error {
			s.objects[standard], s.objects[mirror] = replacementObject, replacementObject
			return nil
		})
	}()
	<-writerStarted
	select {
	case err := <-writerDone:
		close(resumeRead)
		<-readerDone
		t.Fatalf("writer completed while the first read was held: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	close(resumeRead)
	if err := <-readerDone; err != nil {
		t.Fatalf("reader did not observe one original slot version: %v", err)
	}
	if err := <-writerDone; err != nil {
		t.Fatal(err)
	}
	if s.reads[standard] != 1 || s.reads[mirror] != 1 {
		t.Fatalf("direct read did not inspect standard and mirror once: %v", s.reads)
	}
	key, err := adapter.ReadPublicKey(session, slot)
	if err != nil || !piv.PublicKeysEqual(key, &replacement.PublicKey) {
		t.Fatalf("later read did not observe the replacement: %v", err)
	}
}

func TestYubiKeyReplacementFailureDoesNotExposeOldKey(t *testing.T) {
	const slot = piv.SlotSignature
	for _, tc := range []struct {
		name    string
		applied bool
	}{
		{"import never applied", false},
		{"import applied before response was lost", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newLifecycleCard(t, false, false, false)
			previous := lifecycleKey(t)
			s.key, s.next = previous, lifecycleKey(t)
			a := yubikey.NewAdapter()
			if err := a.PutCertificate(s.session(), slot, lifecycleCert(t, previous)); err != nil {
				t.Fatal(err)
			}
			if key, err := a.ReadPublicKey(s.session(), slot); err != nil || !piv.PublicKeysEqual(key, &previous.PublicKey) {
				t.Fatalf("the previous public key must be available before import: %v", err)
			}
			s.keyError = errors.New("lost import response")
			s.keyErrorAfterApply = tc.applied
			err := a.ImportKey(s.session(), slot, piv.AlgECCP256, s.next, 0, 0)
			var partial *adapters.SlotMutationError
			if !errors.As(err, &partial) || partial.Stage != "import command" || !partial.PrivateKeyMayHaveChanged || !errors.Is(err, s.keyError) {
				t.Fatalf("partial failure: %v", err)
			}
			wantPrivate := previous
			if tc.applied {
				wantPrivate = s.next
			}
			if !s.key.Equal(wantPrivate) {
				t.Fatal("modeled private state does not match the fault timing")
			}
			reconnected := s.session()
			if key, err := a.ReadPublicKey(reconnected, slot); key != nil || !errors.Is(err, piv.ErrPublicKeyNotFound) {
				t.Fatalf("expected unavailable public key after reconnect, got %v and %v", key, err)
			}
			if der, err := a.ReadCertificate(reconnected, slot); der != nil || !iso7816.IsStatus(err, iso7816.SwFileNotFound) {
				t.Fatalf("expected certificate absence after reconnect, got %X and %v", der, err)
			}
		})
	}
}

func TestYubiKeyNativePersistenceWhenStandaloneObjectsAreUnsupported(t *testing.T) {
	s := newLifecycleCard(t, true, false, false)
	s.next = lifecycleKey(t)
	tag, _ := yubikey.PublicKeyObjectID(piv.SlotSignature)
	s.writeError[tag] = iso7816.StatusError(iso7816.SwFileNotFound)
	key, err := yubikey.NewAdapter().GenerateKey(s.session(), piv.SlotSignature, piv.AlgECCP256, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	got, err := yubikey.NewAdapter().ReadPublicKey(s.session(), piv.SlotSignature)
	if err != nil || !piv.PublicKeysEqual(got, key) {
		t.Fatalf("native persistence: %v", err)
	}
	d, err := yubikey.NewAdapter().DescribeSlot(s.session(), piv.SlotSignature)
	if err != nil || d.ManagedKeyState != adapters.SlotStatePresent {
		t.Fatalf("native public metadata must be logical key evidence: %+v %v", d, err)
	}
	a := yubikey.NewAdapter()
	if err := a.PutCertificate(s.session(), piv.SlotSignature, lifecycleCert(t, s.key)); err != nil {
		t.Fatal(err)
	}
	if err := a.DeleteCertificate(s.session(), piv.SlotSignature); err != nil {
		t.Fatal(err)
	}
	if got, err := a.ReadPublicKey(s.session(), piv.SlotSignature); err != nil || !piv.PublicKeysEqual(got, key) {
		t.Fatalf("native key lost on certificate removal: %v", err)
	}
}

func TestYubiKeyInvalidImportDoesNotMutate(t *testing.T) {
	s := newLifecycleCard(t, false, false, false)
	var nilKey *ecdsa.PrivateKey
	for _, key := range []crypto.PrivateKey{nilKey, "invalid", &ecdsa.PrivateKey{}} {
		if err := yubikey.NewAdapter().ImportKey(s.session(), piv.SlotSignature, piv.AlgECCP256, key, 0, 0); err == nil {
			t.Fatal("invalid import accepted")
		}
	}
	if err := yubikey.NewAdapter().ImportKey(s.session(), piv.SlotSignature, piv.AlgRSA2048, &rsa.PrivateKey{}, 0, 0); err == nil {
		t.Fatal("invalid RSA accepted")
	}
	ed := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	ed[len(ed)-1] ^= 1
	if err := yubikey.NewAdapter().ImportKey(s.session(), piv.SlotSignature, piv.AlgEd25519, ed, 0, 0); err == nil {
		t.Fatal("mismatched Ed25519 accepted")
	}
	if len(s.card.TransmittedCommands) != 0 {
		t.Fatal("invalid input reached card")
	}
}

func TestGeneratedKeyPersistenceFailureIsPartial(t *testing.T) {
	for _, fusion := range []bool{false, true} {
		t.Run(fmt.Sprint(fusion), func(t *testing.T) {
			s := newLifecycleCard(t, false, false, fusion)
			s.key = lifecycleKey(t)
			s.next = lifecycleKey(t)
			var a interface {
				adapters.CertificateAdapter
				adapters.KeyGenerationPolicyAdapter
			} = yubikey.NewAdapter()
			if fusion {
				a = safenet.NewAdapter()
			}
			if err := a.PutCertificate(s.session(), piv.SlotSignature, lifecycleCert(t, s.key)); err != nil {
				t.Fatal(err)
			}
			s.persistError = errors.New("lost storage response")
			key, err := a.GenerateKey(s.session(), piv.SlotSignature, piv.AlgECCP256, 0, 0)
			var partial *adapters.SlotMutationError
			if key == nil || !errors.As(err, &partial) || !partial.PrivateKeyMayHaveChanged || !errors.Is(err, s.persistError) {
				t.Fatalf("generated key/persistence failure: %v", err)
			}
			if _, err := a.ReadPublicKey(s.session(), piv.SlotSignature); !errors.Is(err, piv.ErrPublicKeyNotFound) {
				t.Fatalf("old public key survived failed persistence: %v", err)
			}
		})
	}
}

func TestCompressedCertificateAcrossManagedAdapters(t *testing.T) {
	for _, profile := range []struct {
		name           string
		native, fusion bool
	}{
		{"YubiKey-stored", false, false}, {"YubiKey-native", true, false}, {"SafeNet-mirror", false, true},
	} {
		t.Run(profile.name, func(t *testing.T) {
			s := newLifecycleCard(t, profile.native, false, profile.fusion)
			s.key = lifecycleKey(t)
			var a adapters.CertificateAdapter = yubikey.NewAdapter()
			if profile.fusion {
				a = safenet.NewAdapter()
			}
			slot := piv.SlotSignature
			der := lifecycleCert(t, s.key)
			if err := a.PutCertificate(s.session(), slot, der); err != nil {
				t.Fatal(err)
			}
			var compressed bytes.Buffer
			writer := gzip.NewWriter(&compressed)
			if _, err := writer.Write(der); err != nil {
				t.Fatal(err)
			}
			if err := writer.Close(); err != nil {
				t.Fatal(err)
			}
			body := iso7816.EncodeTLV(0x70, compressed.Bytes())
			body = append(body, iso7816.EncodeTLV(0x71, []byte{1})...)
			body = append(body, iso7816.EncodeTLV(0xFE, nil)...)
			tag, _ := piv.ObjectIDForSlot(slot)
			s.objects[tag] = iso7816.EncodeTLV(0x53, body)
			key, err := a.ReadPublicKey(s.session(), slot)
			if err != nil || !piv.PublicKeysEqual(key, &s.key.PublicKey) {
				t.Fatalf("GZIP blocked public key: %v", err)
			}
			got, err := a.ReadCertificate(s.session(), slot)
			if err != nil || !bytes.Equal(got, der) {
				t.Fatalf("GZIP export did not return DER: %v", err)
			}
			d, err := a.(adapters.SlotInspector).DescribeSlot(s.session(), slot)
			if err != nil || d.PublicKeyError != nil || d.CertSource != adapters.CertificateSourceStandard || !bytes.Equal(d.CertDER, der) || !bytes.Equal(d.CertRaw, compressed.Bytes()) {
				t.Fatalf("compressed inspection: %+v %v", d, err)
			}
			if err := a.DeleteCertificate(s.session(), slot); err != nil {
				t.Fatal(err)
			}
			key, err = a.ReadPublicKey(s.session(), slot)
			if err != nil || !piv.PublicKeysEqual(key, &s.key.PublicKey) {
				t.Fatalf("GZIP delete lost public key: %v", err)
			}
		})
	}
}
