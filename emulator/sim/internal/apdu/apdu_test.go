package apdu

import (
	"encoding/hex"
	"testing"
)

func TestStrictCommandForms(t *testing.T) {
	for _, tc := range []struct {
		raw      string
		data     int
		le       int
		extended bool
	}{
		{"00200080", 0, -1, false},
		{"0020008000", 0, 256, false},
		{"002000800104", 1, -1, false},
		{"0020008002040500", 2, 256, false},
		{"00200080000000", 0, 65536, true},
		{"0020008000000104", 1, -1, true},
		{"00200080000001040000", 1, 65536, true},
	} {
		t.Run(tc.raw, func(t *testing.T) {
			raw, _ := hex.DecodeString(tc.raw)
			c, err := Parse(raw)
			if err != nil || len(c.Data) != tc.data || c.Le != tc.le || c.HasLe != (tc.le >= 0) || c.Extended != tc.extended {
				t.Fatalf("unexpected form: %+v, %v", c, err)
			}
		})
	}
	for _, raw := range []string{
		"0020",                   // short header
		"002000800013",           // extra byte in case 2
		"002000800204",           // incomplete data
		"0020008001040000",       // two-byte short-form Le
		"002000800000000000",     // extended Lc zero
		"002000800000010400",     // one-byte extended-form Le
		"002000800000010400FF00", // extra byte after extended-form Le
	} {
		t.Run(raw, func(t *testing.T) {
			data, _ := hex.DecodeString(raw)
			if _, err := Parse(data); err == nil {
				t.Fatal("accepted invalid form")
			}
		})
	}
}

func TestClassCoding(t *testing.T) {
	for _, tc := range []struct {
		cla         byte
		channel     uint8
		proprietary bool
		chain       bool
		valid       bool
	}{
		{0x00, 0, false, false, true},
		{0x13, 3, false, true, true},
		{0x81, 1, true, false, true},
		{0x92, 2, true, true, true},
		{0x0C, 0, false, false, false},
		{0xA0, 0, true, false, false},
		{0x40, 0, false, false, false},
	} {
		c, err := Parse([]byte{tc.cla, 0x20, 0, 0x80})
		if err != nil || c.SupportedClass() != tc.valid || c.Channel != tc.channel ||
			c.Proprietary != tc.proprietary || c.Chain != tc.chain {
			t.Fatalf("CLA %02x decoded as %+v, %v", tc.cla, c, err)
		}
	}
}
