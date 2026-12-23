package sim_test

import (
	"bytes"
	"crypto/elliptic"
	"errors"
	"slices"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/safenet"
	"github.com/PeculiarVentures/piv-go/emulator/catalog"
	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestFusionManagedReset(t *testing.T) {
	targets := append(fusionPrimaryImportTargets[:], fusionRetiredImportTargets()...)
	for _, tc := range []struct {
		name      string
		populated bool
	}{
		{"empty", false},
		{"populated", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := newFusionResetCard(t, targets, tc.populated)
			adapter := safenet.NewAdapter()
			card.checkSlots(t, tc.populated, card.kit.PIN())
			assertFusionObjectPair(t, card.client, piv.ObjectCHUID, fusionResetCHUIDAlias, tc.populated)

			checkFusionResetRejectedCredential(t, card.client.VerifyPIN(card.factory.PIN()), piv.CredentialPIN, 4)
			checkFusionResetRejectedCredential(t, card.client.UnblockPIN(card.factory.PUK(), card.kit.PIN()), piv.CredentialPUK, 4)
			if err := card.client.AuthenticateManagementKeyWithAlgorithm(piv.AlgAES128, card.factory.MGM()); !iso7816.IsStatus(err, iso7816.SwConditionsNotMet) {
				t.Fatalf("factory management key on the unreset card: %v", err)
			}
			session := card.session(card.conn, card.kit)
			checkFusionResetCounters(t, adapter, session, 4, 4, 15)

			puk := card.kit.PUK()
			for attempt := 1; attempt <= 2; attempt++ {
				wire := &fusionResetRecorder{Conn: card.conn}
				session.Client = piv.NewClient(wire)
				if err := adapter.ResetToken(session, adapters.ResetTokenParams{PUK: puk}); err != nil {
					t.Fatalf("managed reset %d: %v", attempt, err)
				}
				checkFusionResetSession(t, session, card.factory)
				wire.checkGenerationClears(t, targets)
				wire.checkPublicClearReadbacks(t)
				card.reopen(t)
				assertFusionPublicStatus(t, card.client, piv.ObjectCCC, iso7816.SwWrongData)
				card.checkFactoryCredentials(t, adapter)
				card.checkSlots(t, false, card.factory.PIN())
				assertFusionObjectPair(t, card.client, piv.ObjectCHUID, fusionResetCHUIDAlias, false)
				if err := card.client.Select(); err != nil {
					t.Fatal(err)
				}
				puk = card.factory.PUK()
			}
		})
	}
}

func TestFusionManagedResetWrongManagementKey(t *testing.T) {
	card := newFusionResetCard(t, fusionResetFailureTargets(), true)
	adapter := safenet.NewAdapter()
	wire := &fusionResetRecorder{Conn: card.conn}
	session := card.session(wire, card.factory)
	err := adapter.ResetToken(session, adapters.ResetTokenParams{PUK: card.kit.PUK()})
	checkFusionResetError(t, err, "authentication", piv.NotSent)
	if !iso7816.IsStatus(err, iso7816.SwConditionsNotMet) || wire.count(0x87) != 2 {
		t.Fatalf("expected a single rejected management authentication: %v", err)
	}
	if wire.count(0xdb)+wire.count(0x2c)+wire.count(0x24) != 0 {
		t.Fatal("reset issued a mutation after management authentication failed")
	}
	checkFusionResetSession(t, session, card.factory)

	card.reopen(t)
	card.checkOriginalCredentials(t, adapter, 5, 15)
	card.checkSlots(t, true, card.kit.PIN())
	assertFusionObjectPair(t, card.client, piv.ObjectCHUID, fusionResetCHUIDAlias, true)
}

func TestFusionManagedResetWrongPUK(t *testing.T) {
	card := newFusionResetCard(t, fusionResetFailureTargets(), true)
	adapter := safenet.NewAdapter()
	wire := &fusionResetRecorder{Conn: card.conn}
	session := card.session(wire, card.kit)
	err := adapter.ResetToken(session, adapters.ResetTokenParams{PUK: card.factory.PUK()})
	checkFusionResetError(t, err, "restore default PIN", piv.Unknown)
	checkFusionResetRejectedCredential(t, err, piv.CredentialPUK, 4)
	wire.checkGenerationClears(t, append(fusionPrimaryImportTargets[:], fusionRetiredImportTargets()...))
	if wire.count(0x2c) != 1 || wire.count(0x24) != 0 || wire.hasWrite(0xff840b) {
		t.Fatal("reset retried the failed PUK or proceeded to credential replacement")
	}
	checkFusionResetSession(t, session, card.kit)

	card.reopen(t)
	card.checkOriginalCredentials(t, adapter, 4, 16)
	card.checkSlots(t, false, card.kit.PIN())
	assertFusionObjectPair(t, card.client, piv.ObjectCHUID, fusionResetCHUIDAlias, false)
}

func TestFusionManagedResetDroppedResponse(t *testing.T) {
	card := newFusionResetCard(t, fusionResetFailureTargets(), true)
	adapter := safenet.NewAdapter()
	wire := &fusionResetRecorder{Conn: card.conn}
	session := card.session(wire, card.kit)
	if err := card.device.InjectFault(sim.Fault{Class: sim.CommandPutDataFinal, Point: sim.FaultDropAfterCommit, Occurrence: 2}); err != nil {
		t.Fatal(err)
	}
	err := adapter.ResetToken(session, adapters.ResetTokenParams{PUK: card.kit.PUK()})
	checkFusionResetError(t, err, "clear generation public object", piv.Unknown)
	if !errors.Is(err, sim.ErrTransport) {
		t.Fatalf("reset lost the transport failure: %v", err)
	}
	want := []fusionResetExchange{
		{ins: 0xdb, object: 0xff900e, template: 0x7f48, status: iso7816.SwSuccess},
		{ins: 0xdb, object: 0xff900e, template: 0x7f49},
	}
	if wire.count(0xdb) != 2 || !slices.Equal(wire.generationClears(), want) || wire.exchanges[len(wire.exchanges)-1] != want[1] {
		t.Fatal("reset continued or retried after losing the Card Authentication public-clear response")
	}
	checkFusionResetSession(t, session, card.kit)

	card.reopen(t)
	card.checkOriginalCredentials(t, adapter, 5, 16)
	selectFusionAdmin(t, card.conn)
	if err := card.client.VerifyPIN(card.kit.PIN()); err != nil {
		t.Fatalf("original PIN after interrupted reset: %v", err)
	}
	// Both generation clears committed. The separate published object was next.
	card.checkSlot(t, card.slots[0], false, true)
	card.checkSlot(t, card.slots[1], true, true)
	assertFusionObjectPair(t, card.client, piv.ObjectCHUID, fusionResetCHUIDAlias, true)
}

const (
	fusionResetCardID     = "fusion-managed-reset"
	fusionResetCHUIDAlias = 0xfff302
)

type fusionResetCard struct {
	repo         store.Repository
	device       *sim.Device
	conn         *sim.Conn
	client       *piv.Client
	kit, factory *sim.Credentials
	slots        []fusionResetSlot
}

type fusionResetSlot struct {
	target  fusionImportTarget
	fixture fusionImportFixture
}

func fusionResetFailureTargets() []fusionImportTarget {
	return []fusionImportTarget{fusionPrimaryImportTargets[3], fusionRetiredImportTargets()[1]}
}

func newFusionResetCard(t *testing.T, targets []fusionImportTarget, populated bool) *fusionResetCard {
	t.Helper()
	image := testImage(t, "fusion-public@1")
	if populated {
		image.Cells["chuid"] = catalog.CellSpec{ArtifactID: "chuid-synthetic@1"}
	}
	factory, err := sim.FactoryCredentials(image)
	if err != nil {
		t.Fatal(err)
	}
	kit := sim.NewCredentials("761092", "72649581", bytes.Repeat([]byte{0xa7}, 16))
	repo := store.NewMemory()
	device, err := sim.Create(t.Context(), repo, fusionResetCardID, image, kit)
	if err != nil {
		t.Fatal(err)
	}
	checkDeviceOnCleanup(t, device)
	conn, client := selectedCard(t, device)
	card := &fusionResetCard{repo: repo, device: device, conn: conn, client: client, kit: kit, factory: factory}
	adapter := safenet.NewAdapter()
	session := card.session(conn, kit)
	for _, target := range targets {
		slot := fusionResetSlot{target: target}
		if populated {
			slot.fixture = newFusionECFixture(t, piv.AlgECCP256, elliptic.P256())
			if err := adapter.ImportKey(session, target.slot, slot.fixture.algorithm, slot.fixture.private, piv.PinPolicyDefault, piv.TouchPolicyDefault); err != nil {
				t.Fatalf("import reset fixture into slot %s: %v", target.slot, err)
			}
		}
		card.slots = append(card.slots, slot)
	}
	return card
}

func (c *fusionResetCard) session(card piv.Card, kit *sim.Credentials) *adapters.Session {
	return adapters.NewSession(piv.NewClient(card), adapters.WithReaderName(c.device.Info().ReaderName),
		adapters.WithManagementCredentials(piv.AlgAES128, kit.MGM()))
}

func (c *fusionResetCard) reopen(t *testing.T) {
	t.Helper()
	if err := c.device.Close(); err != nil {
		t.Fatal(err)
	}
	c.device = reopenTestCard(t, c.repo, fusionResetCardID)
	c.conn, c.client = selectedCard(t, c.device)
}

func (c *fusionResetCard) checkSlots(t *testing.T, present bool, pin string) {
	t.Helper()
	selectFusionAdmin(t, c.conn)
	if err := c.client.VerifyPIN(pin); err != nil {
		t.Fatalf("verify PIN for slot checks: %v", err)
	}
	for _, slot := range c.slots {
		c.checkSlot(t, slot, present, present)
	}
}

func (c *fusionResetCard) checkSlot(t *testing.T, slot fusionResetSlot, generationPresent, publicPresent bool) {
	t.Helper()
	target := slot.target
	standard, err := piv.ObjectIDForSlot(target.slot)
	if err != nil {
		t.Fatal(err)
	}
	status, algorithm, origin := byte(0x03), byte(0xff), byte(0)
	if generationPresent {
		status, algorithm, origin = 0x05, slot.fixture.algorithm, 0xaa
	}
	if ref := fusionImportMetadata(t, c.conn, target.generation, status, algorithm, origin); ref != byte(target.slot) {
		t.Fatalf("generation object %06X identifies slot %02X, want %s", target.generation, ref, target.slot)
	}
	var public []byte
	if publicPresent {
		public = slot.fixture.canonicalMirror
	}
	fusionImportRead(t, c.conn, standard, public, 0)
	fusionImportRead(t, c.conn, target.mirror, public, 0)
	if slot.fixture.public == nil {
		return
	}
	err = checkFusionSignature(c.client, slot.fixture.algorithm, target.slot, slot.fixture.public)
	if generationPresent && err != nil || !generationPresent && !iso7816.IsStatus(err, iso7816.SwIncorrectP1P2) {
		t.Fatalf("old key operation in slot %s (generation present %t): %v", target.slot, generationPresent, err)
	}
}

func (c *fusionResetCard) checkFactoryCredentials(t *testing.T, adapter *safenet.Adapter) {
	t.Helper()
	session := c.session(c.conn, c.factory)
	checkFusionResetCounters(t, adapter, session, 5, 5, 16)
	checkFusionResetRejectedCredential(t, c.client.VerifyPIN(c.kit.PIN()), piv.CredentialPIN, 4)
	checkFusionResetRejectedCredential(t, c.client.UnblockPIN(c.kit.PUK(), c.factory.PIN()), piv.CredentialPUK, 4)
	if err := c.client.AuthenticateManagementKeyWithAlgorithm(piv.AlgAES128, c.kit.MGM()); !iso7816.IsStatus(err, iso7816.SwConditionsNotMet) {
		t.Fatalf("old management key after reset: %v", err)
	}
	checkFusionResetCounters(t, adapter, session, 4, 4, 15)
	if err := c.client.VerifyPIN(c.factory.PIN()); err != nil {
		t.Fatalf("restored PIN: %v", err)
	}
	if err := c.client.UnblockPIN(c.factory.PUK(), c.factory.PIN()); err != nil {
		t.Fatalf("restored PUK: %v", err)
	}
	if err := c.client.AuthenticateManagementKeyWithAlgorithm(piv.AlgAES128, c.factory.MGM()); err != nil {
		t.Fatalf("restored AES-128 management key: %v", err)
	}
	checkFusionResetCounters(t, adapter, session, 5, 5, 16)
}

func (c *fusionResetCard) checkOriginalCredentials(t *testing.T, adapter *safenet.Adapter, pukLeft, mgmLeft int) {
	t.Helper()
	session := c.session(c.conn, c.kit)
	checkFusionResetCounters(t, adapter, session, 5, pukLeft, mgmLeft)
	if err := c.client.VerifyPIN(c.kit.PIN()); err != nil {
		t.Fatalf("original PIN: %v", err)
	}
	if err := c.client.UnblockPIN(c.kit.PUK(), c.kit.PIN()); err != nil {
		t.Fatalf("original PUK: %v", err)
	}
	if err := c.client.AuthenticateManagementKeyWithAlgorithm(piv.AlgAES128, c.kit.MGM()); err != nil {
		t.Fatalf("original AES-128 management key: %v", err)
	}
}

func checkFusionResetCounters(t *testing.T, adapter *safenet.Adapter, session *adapters.Session, pinLeft, pukLeft, mgmLeft int) {
	t.Helper()
	for _, tc := range []struct {
		kind piv.PINType
		left int
	}{{piv.PINTypeCard, pinLeft}, {piv.PINTypePUK, pukLeft}} {
		status, err := adapter.PINStatus(session, tc.kind)
		if err != nil || status.MaxRetries != 5 || status.RetriesLeft != tc.left || status.Blocked {
			t.Fatalf("reference %02X status = %+v, %v; want %d/5 retries", tc.kind, status, err, tc.left)
		}
	}
	status, err := adapter.ManagementKeyStatus(session)
	if err != nil || status.MaxRetries != 16 || status.RetriesLeft != mgmLeft || status.Blocked {
		t.Fatalf("management key status = %+v, %v; want %d/16 retries", status, err, mgmLeft)
	}
}

func checkFusionResetSession(t *testing.T, session *adapters.Session, kit *sim.Credentials) {
	t.Helper()
	if session.ManagementAlgorithm != piv.AlgAES128 || !bytes.Equal(session.ManagementKey, kit.MGM()) {
		t.Fatal("session did not retain the expected AES-128 management credentials")
	}
}

func checkFusionResetRejectedCredential(t *testing.T, err error, kind piv.CredentialKind, left int) {
	t.Helper()
	var rejected *piv.CredentialRejectedError
	if !errors.As(err, &rejected) || rejected.Kind != kind || rejected.RetriesLeft != left {
		t.Fatalf("credential kind %d rejection: %v; want %d retries left", kind, err, left)
	}
}

func checkFusionResetError(t *testing.T, err error, stage string, outcome piv.Outcome) {
	t.Helper()
	var operation *piv.OperationError
	if !errors.As(err, &operation) || operation.Operation != piv.OperationReset || operation.Stage != stage || operation.Outcome != outcome {
		t.Fatalf("managed reset error: %v; want stage %q and outcome %v", err, stage, outcome)
	}
}

// The recorder keeps only command identifiers and direct status words.
type fusionResetRecorder struct {
	*sim.Conn
	exchanges []fusionResetExchange
}

type fusionResetExchange struct {
	ins              byte
	object, template uint
	status           uint16
}

func (r *fusionResetRecorder) DirectAPDUResponses(transport any) bool { return r == transport }

func (r *fusionResetRecorder) Transmit(frame []byte) ([]byte, error) {
	reply, err := r.Conn.Transmit(frame)
	cmd, parseErr := iso7816.ParseCommand(frame)
	if parseErr != nil {
		return reply, err
	}
	exchange := fusionResetExchange{ins: cmd.Ins}
	if cmd.Cla == 0 && (cmd.Ins == 0xcb || cmd.Ins == 0xdb) {
		selector, value, parseErr := iso7816.ParseTLV(cmd.Data)
		if parseErr == nil && selector.Tag == 0x5c {
			for _, digit := range selector.Value {
				exchange.object = exchange.object<<8 | uint(digit)
			}
			switch {
			case bytes.Equal(value, []byte{0x7f, 0x48, 0}):
				exchange.template = 0x7f48
			case bytes.Equal(value, []byte{0x7f, 0x49, 0}):
				exchange.template = 0x7f49
			case bytes.Equal(value, []byte{0x53, 0}):
				exchange.template = 0x53
			}
		}
	}
	if response, parseErr := iso7816.ParseResponse(reply); err == nil && parseErr == nil {
		exchange.status = response.StatusWord()
	}
	r.exchanges = append(r.exchanges, exchange)
	return reply, err
}

func (r *fusionResetRecorder) count(ins byte) int {
	count := 0
	for _, exchange := range r.exchanges {
		if exchange.ins == ins {
			count++
		}
	}
	return count
}

func (r *fusionResetRecorder) hasWrite(tag uint) bool {
	return slices.ContainsFunc(r.exchanges, func(exchange fusionResetExchange) bool {
		return exchange.ins == 0xdb && exchange.object == tag
	})
}

func (r *fusionResetRecorder) generationClears() []fusionResetExchange {
	var clears []fusionResetExchange
	for _, exchange := range r.exchanges {
		if exchange.ins == 0xdb && (exchange.template == 0x7f48 || exchange.template == 0x7f49) {
			clears = append(clears, exchange)
		}
	}
	return clears
}

func (r *fusionResetRecorder) checkGenerationClears(t *testing.T, targets []fusionImportTarget) {
	t.Helper()
	clears := r.generationClears()
	first := fusionResetExchange{ins: 0xdb, object: 0xff900e, template: 0x7f48, status: iso7816.SwSuccess}
	if len(clears) != 2*len(targets) || len(clears) == 0 || clears[0] != first {
		t.Fatalf("generation clears = %d, want %d beginning with successful 9E/7F48", len(clears), 2*len(targets))
	}
	for _, target := range targets {
		for _, template := range []uint{0x7f48, 0x7f49} {
			want := fusionResetExchange{ins: 0xdb, object: target.generation, template: template, status: iso7816.SwSuccess}
			if !slices.Contains(clears, want) {
				t.Fatalf("slot %s missing a successful %04X clear", target.slot, template)
			}
		}
	}
}

func (r *fusionResetRecorder) checkPublicClearReadbacks(t *testing.T) {
	t.Helper()
	const absent = iso7816.SwFileNotFound
	want := map[uint]uint16{
		piv.ObjectPIVAuthKey:     absent,
		piv.ObjectDigitalSigKey:  absent,
		piv.ObjectKeyMgmtKey:     absent,
		piv.ObjectCardAuthKey:    absent,
		piv.ObjectFingerprint1:   absent,
		piv.ObjectFingerprint2:   absent,
		piv.ObjectPrintedInfo:    absent,
		piv.ObjectFacialImage:    absent,
		piv.ObjectSecurityObject: absent,
		piv.ObjectCCC:            iso7816.SwSuccess,
	}
	seen := make(map[uint]bool, len(want))
	for i, exchange := range r.exchanges {
		if exchange.ins != 0xdb || exchange.template != 0x53 {
			continue
		}
		status, expected := want[exchange.object]
		if !expected {
			if exchange.status == absent {
				t.Fatalf("unexpected 6A82 clear for public object %06X", exchange.object)
			}
			continue
		}
		if seen[exchange.object] || exchange.status != status {
			t.Fatalf("public object %06X clear returned %04X, want one clear with %04X", exchange.object, exchange.status, status)
		}
		seen[exchange.object] = true
		if exchange.object == piv.ObjectCCC {
			if i+1 < len(r.exchanges) {
				next := r.exchanges[i+1]
				if next.ins == 0xcb && next.object == piv.ObjectCCC {
					t.Fatal("successful CCC clear was followed by a CCC readback")
				}
			}
			continue
		}
		if i+1 == len(r.exchanges) {
			t.Fatalf("public object %06X was not read after the clear returned %04X", exchange.object, status)
		}
		read := r.exchanges[i+1]
		if read.ins != 0xcb || read.object != exchange.object || read.status != status {
			t.Fatalf("public object %06X clear was not followed by a %04X absence readback", exchange.object, status)
		}
	}
	for object, status := range want {
		if !seen[object] {
			t.Errorf("public object %06X is missing a %04X clear", object, status)
		}
	}
}
