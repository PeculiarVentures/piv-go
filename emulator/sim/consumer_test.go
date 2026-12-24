package sim_test

import (
	"bytes"
	"errors"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/admin"
	"github.com/PeculiarVentures/piv-go/adapters/all"
	"github.com/PeculiarVentures/piv-go/adapters/slots"
	"github.com/PeculiarVentures/piv-go/emulator/catalog"
	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestOfflinePIVConsumer(t *testing.T) {
	for _, imageID := range []string{"fusion-public@1", "neo-public@1", "neo-public@2", "yubikey4-public@1", "yubikey4-public@2"} {
		for _, backend := range []string{"memory", "filesystem"} {
			t.Run(imageID+"/"+backend, func(t *testing.T) {
				t.Parallel()
				repo := consumerRepository(t, backend)
				image := testImage(t, imageID)
				if imageID == "fusion-public@1" {
					image = populatedFusionImage(t)
				}
				device, kit := createTestCardFromSpec(t, repo, "sample", image)
				client, rt, _ := selectTestCard(t, device)
				identity, err := adapters.ReadTokenIdentity(rt)
				if err != nil || len(identity.SerialNumber) == 0 || identity.SerialError != nil || identity.Label == "" || identity.LabelError != nil {
					t.Fatalf("identity was not readable: %+v, %v", identity, err)
				}
				if _, err := adapters.ReadCHUID(rt); err != nil {
					t.Fatal(err)
				}
				for _, slot := range []piv.Slot{piv.SlotAuthentication, piv.SlotSignature, piv.SlotKeyManagement, piv.SlotCardAuth} {
					view, err := slots.DescribeSlot(rt, slot)
					if err != nil || view.KeyError != nil || view.CertError != nil {
						t.Fatalf("slot %s inspection: key=%v, certificate=%v, result=%v", slot, view.KeyError, view.CertError, err)
					}
					if slot == piv.SlotSignature && !view.CertPresent {
						t.Fatal("fixture certificate was not readable")
					}
				}
				before := testPINRemaining(t, rt)
				if err := client.VerifyPIN("864297"); err == nil {
					t.Fatal("incorrect synthetic PIN was accepted")
				}
				if got := testPINRemaining(t, rt); got != before-1 {
					t.Fatalf("one failed attempt left %d, want %d", got, before-1)
				}
				if err := device.Close(); err != nil {
					t.Fatal(err)
				}

				reopened := reopenTestCard(t, repo, "sample")
				_, rt, _ = selectTestCard(t, reopened)
				if got := testPINRemaining(t, rt); got != before-1 {
					t.Fatalf("reopen lost one failed attempt: %d, want %d", got, before-1)
				}
				const nextPIN = "497632"
				if err := admin.ChangePIN(rt, kit.PIN(), nextPIN); err != nil {
					t.Fatal(err)
				}
				if err := reopened.Close(); err != nil {
					t.Fatal(err)
				}

				durable := reopenTestCard(t, repo, "sample")
				client, _, _ = selectTestCard(t, durable)
				if err := client.VerifyPIN(nextPIN); err != nil {
					t.Fatalf("new synthetic PIN was not preserved: %v", err)
				}
			})
		}
	}
}

func TestOfflinePublicObjectViews(t *testing.T) {
	repo := store.NewMemory()
	fusion, fusionKey := createTestCardFromSpec(t, repo, "fused", populatedFusionImage(t))
	other, _ := createTestCardFromSpec(t, repo, "untouched", populatedFusionImage(t))
	split, splitKey := createTestCard(t, repo, "split-public@1", "split")
	host, err := sim.NewHost(fusion, other, split)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := host.Close(); err != nil {
			t.Error(err)
		}
	})
	readers, err := host.ListReaders()
	if err != nil || len(readers) != 3 {
		t.Fatalf("host readers = %v, %v", readers, err)
	}
	const main, mirror = 0x5fc10a, 0xfff30a
	updated := iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x70, bytes.Repeat([]byte{0x42}, 280)))
	for _, pair := range []struct {
		device *sim.Device
		kit    *sim.Credentials
		alias  bool
	}{{fusion, fusionKey, true}, {split, splitKey, false}} {
		conn, err := host.Connect(pair.device.Info().ReaderName)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := host.Status(pair.device.Info().ReaderName); err != nil {
			t.Fatal(err)
		}
		if _, err := host.Connect(pair.device.Info().ReaderName); !errors.Is(err, store.ErrBusy) {
			t.Fatalf("second connection = %v, want busy", err)
		}
		client := piv.NewClient(conn)
		if err := client.Select(); err != nil {
			t.Fatal(err)
		}
		previous := testReadObject(t, client, mirror)
		if err := client.AuthenticateManagementKeyWithAlgorithm(piv.AlgAES128, pair.kit.MGM()); err != nil {
			t.Fatal(err)
		}
		if err := client.PutData(main, updated); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(testReadObject(t, client, main), updated) {
			t.Fatal("standard view lost the write")
		}
		want := previous
		if pair.alias {
			want = updated
		}
		if !bytes.Equal(testReadObject(t, client, mirror), want) {
			t.Fatalf("mirror did not follow alias=%t", pair.alias)
		}
		if err := client.PutData(0xfff310, updated); err != nil {
			t.Fatal(err)
		}
		if pair.alias && !bytes.Equal(testReadObject(t, client, 0x5fc10f), updated) {
			t.Fatal("retired slot 84 did not reflect the Fusion mirror write")
		}
		if _, err := client.GetData(0x5fc110); !iso7816.IsStatus(err, 0x6a80) {
			t.Fatalf("neighboring retired slot 85 with alias=%t: got %v, want absent object", pair.alias, err)
		}
		if err := conn.Close(); err != nil {
			t.Fatal(err)
		}
	}
	client, _, _ := selectTestCard(t, other)
	if bytes.Equal(testReadObject(t, client, main), updated) || bytes.Equal(testReadObject(t, client, mirror), updated) {
		t.Fatal("one virtual card modified another")
	}
}

func TestMalformedPINPresentationRevokesAuthorizationWithoutSpendingRetry(t *testing.T) {
	device, kit := createTestCard(t, store.NewMemory(), "neo-public@1", "pin-presentation")
	client, rt, conn := selectTestCard(t, device)
	want := testPINRemaining(t, rt)
	if err := client.VerifyPIN(kit.PIN()); err != nil {
		t.Fatal(err)
	}
	status, err := client.PINStatus(piv.PINTypeCard)
	if err != nil || !status.Verified {
		t.Fatalf("PIN status after valid presentation = %+v, %v", status, err)
	}
	revision := device.Info().Revision
	data := append([]byte(kit.PIN()), 0xff, 0xff)
	command := (&iso7816.Command{Ins: 0x20, P2: 0x80, Data: data, Le: 256}).Bytes()
	if reply, err := conn.Transmit(command); err != nil || !bytes.Equal(reply, []byte{0x67, 0x00}) {
		t.Fatalf("malformed VERIFY response = %X, %v", reply, err)
	}
	status, err = client.PINStatus(piv.PINTypeCard)
	if err != nil || status.Verified || status.RetriesLeft != want || device.Info().Revision != revision {
		t.Fatalf("malformed VERIFY changed persistent state or retained authorization: %+v, %v", status, err)
	}
}

func TestCopiedVirtualConnectionCannotTransmit(t *testing.T) {
	device, kit := createTestCard(t, store.NewMemory(), "neo-public@1", "connection-handle")
	client, _, conn := selectTestCard(t, device)
	copied := *conn
	for _, close := range []bool{false, true} {
		if close {
			if err := device.Close(); err != nil {
				t.Fatal(err)
			}
		}
		err := piv.NewClient(&copied).VerifyPIN(kit.PIN())
		if !errors.Is(err, iso7816.ErrNotTransmitted) || !errors.Is(err, sim.ErrClosed) {
			t.Fatalf("copied handle after closure=%t: %v", close, err)
		}
		if !close {
			if err := client.VerifyPIN(kit.PIN()); err != nil {
				t.Fatalf("original handle was affected: %v", err)
			}
		}
	}
}

func TestFusionPUKAndManagementRetries(t *testing.T) {
	for _, backend := range []string{"memory", "filesystem"} {
		t.Run(backend, func(t *testing.T) {
			t.Parallel()
			repo := consumerRepository(t, backend)
			image, err := catalog.Builtin().Image("fusion-public@1")
			if err != nil {
				t.Fatal(err)
			}
			image.Retries.PIN = &catalog.RetryInit{Max: 5, Left: 1}
			kit, err := sim.FactoryCredentials(image)
			if err != nil {
				t.Fatal(err)
			}
			dev, err := sim.Create(t.Context(), repo, "recovery", image, kit)
			if err != nil {
				t.Fatal(err)
			}
			checkDeviceOnCleanup(t, dev)
			client, rt, _ := selectTestCard(t, dev)
			if err := client.VerifyPIN("864297"); !iso7816.IsStatus(err, 0x63c0) {
				t.Fatalf("last bad PIN attempt: %v", err)
			}
			if err := client.VerifyPIN(kit.PIN()); !iso7816.IsStatus(err, 0x6983) {
				t.Fatalf("valid PIN accepted after lockout: %v", err)
			}
			const newPUK, replacementPIN = "40862593", "827401"
			if err := admin.ChangePUK(rt, kit.PUK(), newPUK); err != nil {
				t.Fatal(err)
			}
			if err := admin.UnblockPIN(rt, kit.PUK(), replacementPIN); err == nil {
				t.Fatal("old PUK was accepted")
			}
			if counters := dev.Info().Counters; !counters["pin"].Blocked || counters["puk"].Left != 4 {
				t.Fatalf("wrong PUK changed the wrong counter: %+v", counters)
			}
			if err := admin.UnblockPIN(rt, newPUK, replacementPIN); err != nil {
				t.Fatal(err)
			}
			wrongMGM := bytes.Repeat([]byte{0xa7}, 16)
			if err := client.AuthenticateManagementKeyWithAlgorithm(piv.AlgAES128, wrongMGM); !iso7816.IsStatus(err, 0x6985) {
				t.Fatalf("incorrect MGM response returned %v", err)
			}
			if err := dev.Close(); err != nil {
				t.Fatal(err)
			}
			reopened := reopenTestCard(t, repo, "recovery")
			client, rt, _ = selectTestCard(t, reopened)
			status, err := admin.ReadManagementKeyStatus(rt)
			if err != nil || status.RetriesLeft != 15 {
				t.Fatalf("expected exactly one persisted MGM attempt: %+v, %v", status, err)
			}
			if err := client.AuthenticateManagementKeyWithAlgorithm(piv.AlgAES128, kit.MGM()); err != nil {
				t.Fatal(err)
			}
			if counters := reopened.Info().Counters; counters["mgm"].Left != 16 || counters["puk"].Left != 5 || counters["pin"].Left != 5 {
				t.Fatalf("successful recovery did not restore the expected counters: %+v", counters)
			}
			if err := client.VerifyPIN(replacementPIN); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func consumerRepository(t *testing.T, backend string) store.Repository {
	t.Helper()
	if backend == "memory" {
		return store.NewMemory()
	}
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("file store is supported on macOS and Linux")
	}
	dir, err := store.OpenDir(filepath.Join(t.TempDir(), "virtual"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := dir.Close(); err != nil {
			t.Error(err)
		}
	})
	return dir
}

func createTestCard(t *testing.T, repo store.Repository, imageID, id string) (*sim.Device, *sim.Credentials) {
	t.Helper()
	return createTestCardFromSpec(t, repo, id, testImage(t, imageID))
}

func testImage(t *testing.T, imageID string) catalog.ImageSpec {
	t.Helper()
	image, err := catalog.Builtin().Image(imageID)
	if err != nil {
		t.Fatal(err)
	}
	return image
}

func populatedFusionImage(t *testing.T) catalog.ImageSpec {
	t.Helper()
	image := testImage(t, "fusion-public@1")
	image.Cells["chuid"] = catalog.CellSpec{ArtifactID: "chuid-synthetic@1"}
	image.Cells["slot9c-cert"] = catalog.CellSpec{ArtifactID: "certificate-synthetic@1"}
	return image
}

func createTestCardFromSpec(t *testing.T, repo store.Repository, id string, image catalog.ImageSpec) (*sim.Device, *sim.Credentials) {
	t.Helper()
	dev, kit := createCardFromSpec(t, repo, id, image)
	checkProblemsOnCleanup(t, dev)
	return dev, kit
}

func reopenTestCard(t *testing.T, repo store.Repository, id string) *sim.Device {
	t.Helper()
	dev, err := sim.Open(t.Context(), repo, id)
	if err != nil {
		t.Fatal(err)
	}
	checkDeviceOnCleanup(t, dev)
	return dev
}

func checkDeviceOnCleanup(t *testing.T, dev *sim.Device) {
	t.Helper()
	t.Cleanup(func() {
		if err := dev.Close(); err != nil {
			t.Error(err)
		}
	})
	checkProblemsOnCleanup(t, dev)
}

func checkProblemsOnCleanup(t *testing.T, dev *sim.Device) {
	t.Helper()
	t.Cleanup(func() {
		if err := dev.Problems(); err != nil {
			t.Error(err)
		}
	})
}

func selectTestCard(t *testing.T, dev *sim.Device) (*piv.Client, *adapters.Runtime, *sim.Conn) {
	t.Helper()
	conn, err := dev.Connect()
	if err != nil {
		t.Fatal(err)
	}
	var _ piv.DirectAPDUCard = conn
	client := piv.NewClient(conn)
	if err := client.Select(); err != nil {
		t.Fatal(err)
	}
	info := dev.Info()
	session := adapters.NewSession(client, adapters.WithReaderName(info.ReaderName))
	rt, err := all.NewRegistry().ResolveRuntime(session)
	if err != nil || rt == nil || rt.Adapter == nil || rt.Adapter.Name() != info.AdapterKey {
		t.Fatalf("could not resolve adapter %s: %v", info.AdapterKey, err)
	}
	return rt.Session.Client, rt, conn
}

func testPINRemaining(t *testing.T, rt *adapters.Runtime) int {
	t.Helper()
	status, err := admin.ReadPINStatus(rt, piv.PINTypeCard)
	if err != nil || status.RetriesLeft < 0 {
		t.Fatalf("no finite PIN counter: %+v, %v", status, err)
	}
	return status.RetriesLeft
}

func testReadObject(t *testing.T, c *piv.Client, tag uint) []byte {
	t.Helper()
	data, err := c.GetData(tag)
	if err != nil {
		t.Fatalf("read object %X: %v", tag, err)
	}
	return data
}
