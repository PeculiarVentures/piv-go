package sim_test

import (
	"os"
	"path/filepath"
	"testing"
)

const (
	fusionModel     = "safenet-fusion-4.00"
	neoModel        = "yubikey-neo-3.4.9"
	yubiKey4Model   = "yubikey-4-4.2.8"
	yubiKey543Model = "yubikey-5c-nfc-5.4.3"
	yubiKey573Model = "yubikey-5c-nfc-5.7.3"
	yubiKey574Model = "yubikey-5c-nfc-5.7.4"
)

func testArtifact(t *testing.T, filename string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "internal", "profile", "artifacts", filename))
	if err != nil {
		t.Fatal(err)
	}
	return data
}
