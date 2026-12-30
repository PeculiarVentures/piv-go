package main

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"

	"github.com/PeculiarVentures/piv-go/adapters/yubikey"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

// A missing certificate alone does not prove a slot safe to use. Demand
// direct not-found responses for the key and both possible public objects.
func (r *runner) empty(slot piv.Slot) error {
	cert, err := piv.ObjectIDForSlot(slot)
	if err != nil {
		return err
	}
	pub, err := yubikey.PublicKeyObjectID(slot)
	if err != nil {
		return err
	}
	occupied := false
	for _, cmd := range []*iso7816.Command{
		{Ins: 0xf7, P2: byte(slot), Le: -1},
		{Ins: 0xcb, P1: 0x3f, P2: 0xff, Data: iso7816.EncodeTLV(0x5c, iso7816.EncodeTag(cert)), Le: 256},
		{Ins: 0xcb, P1: 0x3f, P2: 0xff, Data: iso7816.EncodeTLV(0x5c, iso7816.EncodeTag(pub)), Le: 256},
	} {
		_, err := r.client.ExecuteChecked(cmd)
		if err == nil {
			occupied = true
			continue
		}
		status := uint16(0x6a82)
		if cmd.Ins == 0xf7 {
			status = 0x6a88
		}
		if sw, direct := piv.CommandResponseStatus(err); !direct || sw != status || r.wire.responseLength != 2 {
			return errUncertain
		}
	}
	if occupied {
		return errOccupied
	}
	return nil
}

// All imported material is generated in memory. No private-key files are read.
func newImportKey(alg byte) (crypto.PrivateKey, crypto.PublicKey, error) {
	switch alg {
	case piv.AlgECCP256, piv.AlgECCP384:
		curve := elliptic.P256()
		if alg == piv.AlgECCP384 {
			curve = elliptic.P384()
		}
		key, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		return key, key.Public(), nil
	case piv.AlgEd25519:
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		return priv, pub, err
	case piv.AlgX25519:
		key, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		return key, key.PublicKey(), nil
	default:
		bits, ok := map[byte]int{piv.AlgRSA1024: 1024, piv.AlgRSA2048: 2048, piv.AlgRSA3072: 3072, piv.AlgRSA4096: 4096}[alg]
		if !ok {
			return nil, nil, errPolicy
		}
		key, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			return nil, nil, err
		}
		return key, key.Public(), nil
	}
}

func (r *runner) verifyKey(slot piv.Slot, public crypto.PublicKey, origin byte) error {
	tags, err := r.metadata(byte(slot))
	if err != nil {
		return err
	}
	alg, err := piv.PublicKeyAlgorithm(public)
	if err != nil || !bytes.Equal(tags[1], []byte{alg}) || len(tags[2]) != 2 || len(tags[3]) != 1 ||
		(origin != 0 && tags[3][0] != origin) || len(tags[4]) == 0 {
		return errUncertain
	}
	if _, err := fields(tags[4]); err != nil {
		return errUncertain
	}
	got, err := piv.ParsePublicKeyObject(iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x7f49, tags[4])))
	if err != nil {
		return errUncertain
	}
	if opaque, ok := got.(*piv.OpaquePublicKey); ok && opaque.Algorithm == 0 {
		opaque.Algorithm = alg
	}
	if !piv.PublicKeysEqual(got, public) {
		return errUncertain
	}
	r.current.Metadata, r.current.Public = "PASS", "PASS"
	return r.observe("key-readback", map[string]any{"slot": slot.String(), "origin": tags[3][0], "pin_policy": tags[2][0], "touch_policy": tags[2][1], "public_key_matches": true})
}

func (r *runner) createKey(slot piv.Slot, alg, pinPolicy, touchPolicy byte, imported bool) (crypto.PublicKey, error) {
	if !r.active || !r.selected(slot) || r.owned[slot] != nil || r.pending[slot] {
		return nil, errPolicy
	}
	if err := r.empty(slot); err != nil {
		return nil, err
	}
	var public crypto.PublicKey
	var private crypto.PrivateKey
	var err error
	origin := byte(1)
	if imported {
		origin = 2
		private, public, err = newImportKey(alg)
		if err != nil {
			return nil, err
		}
		if k, ok := private.(ed25519.PrivateKey); ok {
			defer clear(k)
		}
	}
	r.current.Create = "NOT_RUN"
	r.phase = "generate"
	r.mutation = slot
	adapter := yubikey.NewAdapter()
	if imported {
		r.phase = "import"
		err = adapter.ImportKey(r.session(), slot, alg, private, pinPolicy, touchPolicy)
	} else {
		public, err = adapter.GenerateKey(r.session(), slot, alg, pinPolicy, touchPolicy)
	}
	r.mutation = 0
	if err != nil {
		r.current.Create = "FAIL"
		if r.stopped == nil && r.pending[slot] && (r.lastSW == 0x6a80 || r.lastSW == 0x6a86 || r.lastSW == 0x6b00) {
			sw := r.lastSW
			if r.reconnect(true) == nil && r.empty(slot) == nil {
				delete(r.pending, slot)
				r.current.Create = "SKIPPED"
				if e := r.observe("create-refusal", map[string]string{"status": fmt.Sprintf("%04X", sw)}); e != nil {
					return nil, e
				}
				return nil, errRejected
			}
		}
		return nil, err
	}
	r.current.Create = "PASS"
	if err := r.reconnect(true); err != nil {
		return nil, err
	}
	if err := r.verifyKey(slot, public, origin); err != nil {
		return nil, err
	}
	r.owned[slot] = public
	delete(r.pending, slot)
	return public, nil
}

func (r *runner) deleteKey(slot piv.Slot) error {
	if r.stopped != nil {
		return r.stopped
	}
	public := r.owned[slot]
	if !r.selected(slot) || public == nil || r.pending[slot] {
		return errPolicy
	}
	if err := r.verifyKey(slot, public, 0); err != nil {
		return err
	}
	if err := r.authenticate(); err != nil {
		return err
	}
	r.phase = "delete-owned-key"
	_, err := r.client.ExecuteChecked(&iso7816.Command{Ins: 0xf6, P1: 0xff, P2: byte(slot), Le: -1})
	if err != nil {
		return err
	}
	if err := r.reconnect(true); err != nil {
		return err
	}
	if err := r.empty(slot); err != nil {
		return err
	}
	delete(r.owned, slot)
	r.current.Cleanup, r.current.Empty = "PASS", "PASS"
	return nil
}

func (r *runner) withKey(slot piv.Slot, alg, pinPolicy, touchPolicy byte, imported bool, fn func(crypto.PublicKey) error) error {
	key, err := r.createKey(slot, alg, pinPolicy, touchPolicy, imported)
	if err != nil {
		return err
	}
	err = fn(key)
	if r.stopped != nil {
		return r.stopped
	}
	if cleanup := r.deleteKey(slot); cleanup != nil {
		r.current.Cleanup = "FAIL"
		return errors.Join(errUncertain, cleanup)
	}
	return err
}

func (r *runner) selected(slot piv.Slot) bool {
	return slot != 0 && (slot == r.primary || slot == r.retired)
}
