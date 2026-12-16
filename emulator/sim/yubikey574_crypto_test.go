package sim_test

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"math/big"
	"testing"

	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

const (
	yubiKey574CryptoImage = "yubikey5c-nfc-5-7-4-crypto@2"
	yubiKey574Slot        = piv.Slot(0x95)
	yubiKey574Message     = "piv-go 5.7.4 synthetic qualification"
)

// The response sizes exclude the status word. The ECDSA signature is
// randomized, so its DER length can vary from the recorded 71 bytes.
func TestYubiKey574CryptoLifecycle(t *testing.T) {
	cases := []struct {
		name      string
		algorithm byte
		generate  []yubiKey574Response
		importLc  []int
		metadata  []yubiKey574Response
	}{
		{"rsa3072", piv.AlgRSA3072, []yubiKey574Response{{256, 256, 0x618e}, {142, 142, 0x9000}},
			[]int{216, 216, 216, 216, 117}, []yubiKey574Response{{-1, 256, 0x6197}, {151, 151, 0x9000}}},
		{"rsa4096", piv.AlgRSA4096, []yubiKey574Response{{256, 256, 0x6100}, {256, 256, 0x610e}, {14, 14, 0x9000}},
			[]int{216, 216, 216, 216, 216, 216, 10}, []yubiKey574Response{{-1, 256, 0x6100}, {256, 256, 0x6117}, {23, 23, 0x9000}}},
		{"ed25519", piv.AlgEd25519, []yubiKey574Response{{256, 37, 0x9000}}, []int{40}, []yubiKey574Response{{-1, 46, 0x9000}}},
		{"x25519", piv.AlgX25519, []yubiKey574Response{{256, 37, 0x9000}}, []int{40}, []yubiKey574Response{{-1, 46, 0x9000}}},
		{"p256", piv.AlgECCP256, nil, []int{40}, []yubiKey574Response{{-1, 79, 0x9000}}},
	}
	device, kit := createTestCard(t, store.NewMemory(), yubiKey574CryptoImage, "yk574-crypto")
	if id := device.Info().ProfileID; id != "yubikey5c-nfc-5-7-4@2" {
		t.Fatalf("profile ID = %s", id)
	}
	_, _, conn := selectTestCard(t, device)
	trace := &yubiKey574Trace{t: t}
	client := piv.NewClient(piv.WithAPDULogger(conn, trace))
	assertYubiKey574EmptySlot(t, client, trace)
	if err := client.VerifyPIN(kit.PIN()); err != nil {
		t.Fatal(err)
	}
	if err := client.AuthenticateManagementKeyWithAlgorithm(piv.AlgAES192, kit.MGM()); err != nil {
		t.Fatal(err)
	}
	trace.checkResponse(t, 3, [4]byte{0, 0x20, 0, 0x80}, 8, []yubiKey574Response{{-1, 0, 0x9000}})
	management := [4]byte{0, 0x87, piv.AlgAES192, 0x9b}
	trace.checkResponse(t, 4, management, 4, []yubiKey574Response{{256, 20, 0x9000}})
	trace.checkResponse(t, 5, management, 20, []yubiKey574Response{{256, 0, 0x9000}})
	if len(trace.frames) != 6 {
		t.Fatalf("authentication preamble had %d frames, want 6", len(trace.frames))
	}

	for _, phase := range []struct {
		name   string
		order  []int
		frames []int
	}{
		{"generate", []int{0, 1, 2, 3}, []int{17, 22, 12, 11}},
		{"import", []int{4, 2, 3, 0, 1}, []int{11, 12, 11, 20, 26}},
	} {
		for caseIndex, i := range phase.order {
			tc := cases[i]
			if !t.Run(phase.name+"/"+tc.name, func(t *testing.T) {
				parent := trace.t
				trace.t = t
				defer func() { trace.t = parent }()
				trace.frames = nil
				assertYubiKey574EmptySlot(t, client, trace)
				start := len(trace.frames)
				origin := byte(1)
				var public crypto.PublicKey
				if phase.name == "generate" {
					var err error
					public, err = client.GenerateKeyPair(yubiKey574Slot, tc.algorithm)
					if err != nil {
						t.Fatal(err)
					}
					trace.checkResponse(t, start, [4]byte{0, 0x47, 0, byte(yubiKey574Slot)}, 5, tc.generate)
				} else {
					origin = 2
					private, expected := yubiKey574ImportKey(t, tc.algorithm)
					public = expected
					if err := client.ImportKey(yubiKey574Slot, tc.algorithm, private, piv.PinPolicyOnce, piv.TouchPolicyNever); err != nil {
						t.Fatal(err)
					}
					if got := len(trace.frames) - start; got != len(tc.importLc) {
						t.Fatalf("import frames = %d, want %d", got, len(tc.importLc))
					}
					for i, lc := range tc.importLc {
						cla := byte(0x10)
						if i == len(tc.importLc)-1 {
							cla = 0
						}
						trace.checkResponse(t, start+i, [4]byte{cla, piv.InsImportKey, tc.algorithm, byte(yubiKey574Slot)}, lc,
							[]yubiKey574Response{{-1, 0, 0x9000}})
					}
				}

				verifyMetadata := func() {
					start := len(trace.frames)
					assertYubiKey574Metadata(t, client, tc.algorithm, origin, piv.PinPolicyOnce, public)
					trace.checkResponse(t, start, [4]byte{0, 0xf7, 0, byte(yubiKey574Slot)}, 0, tc.metadata)
				}
				verifyMetadata()
				verifyYubiKey574PrivateOperation(t, client, trace, tc.algorithm, public)
				verifyMetadata()

				start = len(trace.frames)
				assertLifecycleStatus(t, client, &iso7816.Command{Ins: 0xf6, P1: 0xff, P2: byte(yubiKey574Slot), Le: -1}, 0x9000)
				trace.checkResponse(t, start, [4]byte{0, 0xf6, 0xff, byte(yubiKey574Slot)}, 0, []yubiKey574Response{{-1, 0, 0x9000}})
				assertYubiKey574EmptySlot(t, client, trace)
				if got, want := len(trace.frames), phase.frames[caseIndex]; got != want {
					t.Fatalf("lifecycle had %d frames, want %d", got, want)
				}
			}) {
				return
			}
		}
	}
}

func assertYubiKey574EmptySlot(t *testing.T, client *piv.Client, trace *yubiKey574Trace) {
	t.Helper()
	start := len(trace.frames)
	assertLifecycleStatus(t, client, &iso7816.Command{Ins: 0xf7, P2: byte(yubiKey574Slot), Le: -1}, 0x6a88)
	if _, err := client.ReadCertificate(yubiKey574Slot); !iso7816.IsStatus(err, iso7816.SwFileNotFound) {
		t.Fatalf("read empty slot certificate: %v", err)
	}
	if _, err := client.GetData(0x5fff95); !iso7816.IsStatus(err, iso7816.SwFileNotFound) {
		t.Fatalf("read empty slot standalone public key: %v", err)
	}
	trace.checkResponse(t, start, [4]byte{0, 0xf7, 0, byte(yubiKey574Slot)}, 0, []yubiKey574Response{{-1, 0, 0x6a88}})
	for i := 1; i <= 2; i++ {
		trace.checkResponse(t, start+i, [4]byte{0, 0xcb, 0x3f, 0xff}, 5, []yubiKey574Response{{256, 0, 0x6a82}})
	}
}

func assertYubiKey574Metadata(t *testing.T, client *piv.Client, algorithm, origin, pinPolicy byte, public crypto.PublicKey) {
	t.Helper()
	data := assertLifecycleStatus(t, client, &iso7816.Command{Ins: 0xf7, P2: byte(yubiKey574Slot), Le: -1}, 0x9000)
	fields, err := iso7816.ParseAllTLV(data)
	if err != nil || len(fields) != 4 {
		t.Fatalf("slot metadata could not be parsed: %v", err)
	}
	for tag, want := range map[uint][]byte{1: {algorithm}, 2: {pinPolicy, piv.TouchPolicyNever}, 3: {origin}} {
		field := iso7816.FindTag(fields, tag)
		if field == nil || !bytes.Equal(field.Value, want) {
			t.Fatalf("slot metadata tag %02X = %v, want %X", tag, field, want)
		}
	}
	template := iso7816.FindTag(fields, 4)
	if template == nil {
		t.Fatal("slot metadata is missing its public template")
	}
	payload := append(iso7816.EncodeTLV(0x80, []byte{algorithm}), iso7816.EncodeTLV(0x7f49, template.Value)...)
	got, err := piv.ParsePublicKeyObject(iso7816.EncodeTLV(0x53, payload))
	if err != nil || !piv.PublicKeysEqual(got, public) {
		t.Fatalf("slot metadata public key mismatch: %v", err)
	}
}

func yubiKey574ImportKey(t *testing.T, algorithm byte) (crypto.PrivateKey, crypto.PublicKey) {
	t.Helper()
	var key crypto.Signer
	var err error
	switch algorithm {
	case piv.AlgECCP256:
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case piv.AlgEd25519:
		_, key, err = ed25519.GenerateKey(rand.Reader)
	case piv.AlgX25519:
		private, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return private, private.PublicKey()
	case piv.AlgRSA3072:
		key, err = rsa.GenerateKey(rand.Reader, 3072)
	case piv.AlgRSA4096:
		key, err = rsa.GenerateKey(rand.Reader, 4096)
	default:
		t.Fatalf("unexpected import algorithm %02X", algorithm)
	}
	if err != nil {
		t.Fatal(err)
	}
	return key, key.Public()
}

func verifyYubiKey574PrivateOperation(t *testing.T, client *piv.Client, trace *yubiKey574Trace, algorithm byte, public crypto.PublicKey) {
	t.Helper()
	digest := sha256.Sum256([]byte(yubiKey574Message))
	header := [4]byte{0, 0x87, algorithm, byte(yubiKey574Slot)}
	start := len(trace.frames)
	switch algorithm {
	case piv.AlgRSA3072, piv.AlgRSA4096:
		lc := 394
		fragments := []yubiKey574Response{{256, 256, 0x6188}, {136, 136, 0x9000}}
		if algorithm == piv.AlgRSA4096 {
			lc = 522
			fragments = []yubiKey574Response{{256, 256, 0x6100}, {256, 256, 0x6108}, {8, 8, 0x9000}}
		}
		rsaPublic := public.(*rsa.PublicKey)
		for _, opts := range []piv.RSASignOptions{
			piv.RSAPKCS1v15DigestOptions{Hash: crypto.SHA256},
			piv.RSAPSSOptions{Hash: crypto.SHA256, MGF1Hash: crypto.SHA256, SaltLength: sha256.Size},
		} {
			signature, err := client.SignRSA(algorithm, yubiKey574Slot, rsaPublic, digest[:], opts)
			if err != nil {
				t.Fatal(err)
			}
			switch opts.(type) {
			case piv.RSAPKCS1v15DigestOptions:
				err = rsa.VerifyPKCS1v15(rsaPublic, crypto.SHA256, digest[:], signature)
			case piv.RSAPSSOptions:
				err = rsa.VerifyPSS(rsaPublic, crypto.SHA256, digest[:], signature, &rsa.PSSOptions{SaltLength: sha256.Size})
			}
			if err != nil {
				t.Fatal(err)
			}
			trace.checkResponse(t, start, header, lc, fragments)
			start = len(trace.frames)
		}
	case piv.AlgECCP256:
		ecPublic := public.(*ecdsa.PublicKey)
		signature, err := client.SignECDSA(algorithm, yubiKey574Slot, ecPublic, digest[:])
		if err != nil || !ecdsa.VerifyASN1(ecPublic, digest[:], signature) {
			t.Fatalf("P-256 signature verification failed: %v", err)
		}
		trace.checkResponse(t, start, header, 38, []yubiKey574Response{{256, 4 + len(signature), 0x9000}})
	case piv.AlgEd25519:
		var edPublic ed25519.PublicKey
		switch key := public.(type) {
		case ed25519.PublicKey:
			edPublic = key
		case *piv.OpaquePublicKey:
			edPublic = ed25519.PublicKey(key.Raw)
		}
		for _, message := range [][]byte{nil, []byte(yubiKey574Message)} {
			signature, err := client.Sign(algorithm, yubiKey574Slot, message, piv.RSASignHashNone)
			if err != nil || len(edPublic) != ed25519.PublicKeySize || !ed25519.Verify(edPublic, message, signature) {
				t.Fatalf("Ed25519 signature verification failed: %v", err)
			}
			trace.checkResponse(t, start, header, 6+len(message), []yubiKey574Response{{256, 68, 0x9000}})
			start = len(trace.frames)
		}
	case piv.AlgX25519:
		var xPublic *ecdh.PublicKey
		switch key := public.(type) {
		case *ecdh.PublicKey:
			xPublic = key
		case *piv.OpaquePublicKey:
			var err error
			xPublic, err = ecdh.X25519().NewPublicKey(key.Raw)
			if err != nil {
				t.Fatal(err)
			}
		default:
			t.Fatalf("unexpected X25519 public key type %T", public)
		}
		host, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		want, err := host.ECDH(xPublic)
		if err != nil {
			t.Fatal(err)
		}
		secret, err := client.CalculateSecret(yubiKey574Slot, host.PublicKey().Bytes())
		if err != nil || !bytes.Equal(secret, want) {
			t.Fatalf("X25519 shared secret verification failed: %v", err)
		}
		trace.checkResponse(t, start, header, 38, []yubiKey574Response{{256, 36, 0x9000}})
	}
}

func TestYubiKey574X25519SnapshotAndPIN(t *testing.T) {
	for _, tc := range []struct {
		name, image string
		importKey   bool
	}{
		{"version-1", yubiKey574Image, false},
		{"generated", yubiKey574CryptoImage, false},
		{"imported-always", yubiKey574CryptoImage, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const id = "yk574-x25519"
			repo := store.NewMemory()
			device, kit := createTestCard(t, repo, tc.image, id)
			client, _, _ := selectTestCard(t, device)
			if err := client.AuthenticateManagementKeyWithAlgorithm(piv.AlgAES192, kit.MGM()); err != nil {
				t.Fatal(err)
			}
			origin, policy := byte(1), piv.PinPolicyOnce
			var public crypto.PublicKey
			if tc.importKey {
				origin, policy = 2, piv.PinPolicyAlways
				private, expected := yubiKey574ImportKey(t, piv.AlgX25519)
				public = expected
				if err := client.ImportKey(yubiKey574Slot, piv.AlgX25519, private, policy, piv.TouchPolicyNever); err != nil {
					t.Fatal(err)
				}
			} else {
				var err error
				public, err = client.GenerateKeyPair(yubiKey574Slot, piv.AlgX25519)
				if err != nil {
					t.Fatal(err)
				}
			}
			if err := device.Close(); err != nil {
				t.Fatal(err)
			}

			device = reopenTestCard(t, repo, id)
			_, _, conn := selectTestCard(t, device)
			trace := &yubiKey574Trace{t: t}
			client = piv.NewClient(piv.WithAPDULogger(conn, trace))
			assertYubiKey574Metadata(t, client, piv.AlgX25519, origin, policy, public)
			_, peer := yubiKey574ImportKey(t, piv.AlgX25519)
			peerBytes := peer.(*ecdh.PublicKey).Bytes()
			if tc.image == yubiKey574Image {
				if _, err := client.CalculateSecret(yubiKey574Slot, peerBytes); !iso7816.IsStatus(err, iso7816.SwIncorrectP1P2) {
					t.Fatalf("version 1 agreement = %v, want 6A86", err)
				}
				return
			}
			if _, err := client.CalculateSecret(yubiKey574Slot, peerBytes); !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
				t.Fatalf("agreement before VERIFY = %v, want 6982", err)
			}
			if err := client.VerifyPIN(kit.PIN()); err != nil {
				t.Fatal(err)
			}
			if _, err := client.CalculateSecret(yubiKey574Slot, make([]byte, 32)); !iso7816.IsStatus(err, iso7816.SwWrongData) {
				t.Fatalf("agreement with low-order point = %v, want 6A80", err)
			}
			if policy == piv.PinPolicyAlways {
				if _, err := client.CalculateSecret(yubiKey574Slot, peerBytes); !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
					t.Fatalf("agreement after failed private operation = %v, want 6982", err)
				}
				if err := client.VerifyPIN(kit.PIN()); err != nil {
					t.Fatal(err)
				}
			}
			verifyYubiKey574PrivateOperation(t, client, trace, piv.AlgX25519, public)
			if policy == piv.PinPolicyAlways {
				if _, err := client.CalculateSecret(yubiKey574Slot, peerBytes); !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
					t.Fatalf("agreement twice with PIN Always = %v, want 6982", err)
				}
			}
		})
	}
}

func TestYubiKey574ImportChainPreservesExistingKeyOnFailure(t *testing.T) {
	device, kit := createCard(t, store.NewMemory(), yubiKey574CryptoImage)
	conn, client := selectedCard(t, device)
	_, edPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.ImportKey(yubiKey574Slot, piv.AlgEd25519, edPrivate, 0, 0); !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
		t.Fatalf("import without management authentication = %v, want 6982", err)
	}
	if err := client.AuthenticateManagementKeyWithAlgorithm(piv.AlgAES192, kit.MGM()); err != nil {
		t.Fatal(err)
	}
	public, err := client.GenerateKeyPair(yubiKey574Slot, piv.AlgEd25519)
	if err != nil {
		t.Fatal(err)
	}
	revision := device.Info().Revision
	rsaKey, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	const halfSize = 192
	var data []byte
	// Zero is an invalid CRT coefficient for otherwise valid components.
	for i, part := range []*big.Int{rsaKey.Primes[0], rsaKey.Primes[1], rsaKey.Precomputed.Dp, rsaKey.Precomputed.Dq, new(big.Int)} {
		data = append(data, iso7816.EncodeTLV(uint(i+1), part.FillBytes(make([]byte, halfSize)))...)
	}
	const fragmentSize = 216
	first := &iso7816.Command{Cla: 0x10, Ins: piv.InsImportKey, P1: piv.AlgRSA3072, P2: byte(yubiKey574Slot), Data: data[:fragmentSize], Le: -1}
	remaining := data
	for len(remaining) > fragmentSize {
		part := *first
		part.Data, remaining = remaining[:fragmentSize], remaining[fragmentSize:]
		assertAPDUStatus(t, conn, &part, iso7816.SwSuccess)
		if device.Info().Revision != revision {
			t.Fatal("an intermediate import frame published a snapshot")
		}
	}
	final := *first
	final.Cla, final.Data = 0, remaining
	assertAPDUStatus(t, conn, &final, iso7816.SwWrongData)
	assertYubiKey574Metadata(t, client, piv.AlgEd25519, 1, piv.PinPolicyOnce, public)
	if err := device.Problems(); err != nil {
		t.Fatal(err)
	}

	assertAPDUStatus(t, conn, first, iso7816.SwSuccess)
	final.P1, final.Data = piv.AlgEd25519, iso7816.EncodeTLV(0x07, edPrivate.Seed())
	if reply, err := conn.Transmit(final.Bytes()); reply != nil || !errors.Is(err, sim.ErrUnmodeled) {
		t.Fatalf("mismatched final frame returned %X, %v", reply, err)
	}
	if device.Info().Revision != revision {
		t.Fatal("failed import published a snapshot")
	}
	if err := device.Reinsert(); err != nil {
		t.Fatal(err)
	}
	_, client = selectedCard(t, device)
	assertYubiKey574Metadata(t, client, piv.AlgEd25519, 1, piv.PinPolicyOnce, public)
}
