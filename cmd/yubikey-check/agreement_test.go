package main

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"

	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestAgreementPeerMatchesIndependentPrivateKey(t *testing.T) {
	for _, algorithm := range []byte{piv.AlgECCP256, piv.AlgECCP384, piv.AlgX25519} {
		var private *ecdh.PrivateKey
		var public crypto.PublicKey
		var err error
		switch algorithm {
		case piv.AlgECCP256, piv.AlgECCP384:
			curve := elliptic.P256()
			if algorithm == piv.AlgECCP384 {
				curve = elliptic.P384()
			}
			key, keyErr := ecdsa.GenerateKey(curve, rand.Reader)
			if keyErr != nil {
				t.Fatal(keyErr)
			}
			private, err = key.ECDH()
			public = &key.PublicKey
		case piv.AlgX25519:
			private, err = ecdh.X25519().GenerateKey(rand.Reader)
			public = private.PublicKey()
		}
		if err != nil {
			t.Fatal(err)
		}
		peer, want, err := cryptoAgreementPeer(algorithm, public)
		if err != nil {
			t.Fatal(err)
		}
		peerKey, err := private.Curve().NewPublicKey(peer)
		if err != nil {
			t.Fatal(err)
		}
		actual, err := private.ECDH(peerKey)
		if err != nil || !bytes.Equal(actual, want) {
			t.Fatalf("algorithm %02X host results differ", algorithm)
		}
		clear(actual)
		clear(want)
	}
}

func TestAgreementPeerRejectsMismatchedCurve(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := cryptoAgreementPeer(piv.AlgECCP256, &key.PublicKey); err == nil {
		t.Fatal("accepted a public key on another curve")
	}
}

func TestAgreementTemplateFormsAndResponse(t *testing.T) {
	peer := []byte{4, 1, 2, 3}
	for _, tc := range []struct {
		form string
		tags []uint
	}{
		{"canonical", []uint{0x82, 0x85}},
		{"without-82", []uint{0x85}},
		{"82-after-85", []uint{0x85, 0x82}},
	} {
		command, err := cryptoAgreementCommand(0x95, piv.AlgECCP256, peer, tc.form)
		if err != nil {
			t.Fatal(err)
		}
		outer, rest, err := iso7816.ParseTLV(command.Data)
		if err != nil || len(rest) != 0 || outer.Tag != 0x7c {
			t.Fatal("invalid outer template")
		}
		fields, err := iso7816.ParseAllTLV(outer.Value)
		if err != nil || len(fields) != len(tc.tags) {
			t.Fatal("invalid template fields")
		}
		for i, field := range fields {
			if field.Tag != tc.tags[i] {
				t.Fatal("wrong template order")
			}
			if field.Tag == 0x85 && !bytes.Equal(field.Value, peer) {
				t.Fatal("peer changed")
			}
		}
	}
	if _, err := cryptoAgreementCommand(0x95, piv.AlgECCP256, peer, "other"); err == nil {
		t.Fatal("accepted unknown template")
	}
	got, err := cryptoAgreementOutput(iso7816.EncodeTLV(0x7c, iso7816.EncodeTLV(0x82, peer)))
	if err != nil || !bytes.Equal(got, peer) {
		t.Fatal("lost response value")
	}
	for _, invalid := range [][]byte{nil, {0x7c, 0x01}, iso7816.EncodeTLV(0x7c, iso7816.EncodeTLV(0x85, peer)), iso7816.EncodeTLV(0x7c, append(iso7816.EncodeTLV(0x82, peer), iso7816.EncodeTLV(0x82, peer)...))} {
		if _, err := cryptoAgreementOutput(invalid); err == nil {
			t.Fatal("accepted malformed agreement result")
		}
	}
}
