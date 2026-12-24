package app

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/safenet"
	"github.com/PeculiarVentures/piv-go/emulator/catalog"
	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

type fusionGenerationTestCard struct {
	piv.Card
	transmit   func([]byte) ([]byte, error)
	close      func() error
	unattested bool
}

func (c *fusionGenerationTestCard) Transmit(raw []byte) ([]byte, error) { return c.transmit(raw) }
func (c *fusionGenerationTestCard) Close() error                        { return c.close() }
func (c *fusionGenerationTestCard) DirectAPDUResponses(card any) bool {
	return c == card && !c.unattested
}

func TestKeyGenerateChecksFusionAfterLostResponse(t *testing.T) {
	previous := fusionGenerationProbeDelay
	fusionGenerationProbeDelay = 0
	t.Cleanup(func() { fusionGenerationProbeDelay = previous })

	const slot = piv.SlotAuthentication
	closeErr := errors.New("private close diagnostic")
	for _, tc := range []struct {
		name         string
		fault        sim.FaultPoint
		unresponsive int // Connections after the first that lose every response.
		connections  int
		found        bool
		occupied     bool
		present      bool
		mode         string
		standard     bool
		mirror       bool
		closeErr     error
		preflight    string
		preflightErr error
		success      bool
	}{
		{name: "key created", fault: sim.FaultDropAfterCommit, connections: 2, found: true, present: true},
		{name: "first read fails", fault: sim.FaultDropAfterCommit, unresponsive: 1, connections: 3, found: true, present: true},
		{name: "card stays unresponsive", fault: sim.FaultDropAfterCommit, unresponsive: 3, connections: 4, present: true},
		{name: "no key created", fault: sim.FaultAbortBeforeCommit, connections: 2},
		{name: "command not sent", fault: sim.FaultRejectBefore, connections: 1},
		{name: "existing matching key", fault: sim.FaultAbortBeforeCommit, occupied: true, connections: 2, found: true, present: true},
		{name: "replacement card", fault: sim.FaultDropAfterCommit, mode: "replacement", connections: 2, present: true},
		{name: "canceled", fault: sim.FaultDropAfterCommit, mode: "canceled", connections: 1, present: true},
		{name: "unknown serial", fault: sim.FaultDropAfterCommit, mode: "unknown serial", connections: 1, present: true},
		{name: "serial refused and key generated", mode: "serial refused", connections: 1, success: true, present: true},
		{name: "serial refused and generation response lost", fault: sim.FaultDropAfterCommit, mode: "serial refused", connections: 1, present: true},
		{name: "unsupported serial selection", mode: "serial select unsupported", connections: 1, success: true, present: true},
		{name: "failed close after generation response lost", fault: sim.FaultDropAfterCommit, closeErr: closeErr, connections: 1, present: true},
		{name: "failed close and unavailable serial after generation response lost", fault: sim.FaultDropAfterCommit, mode: "serial refused", closeErr: closeErr, connections: 1, present: true},
		{name: "serial transport error", mode: "serial transport error", preflight: "read serial number", preflightErr: sim.ErrTransport, connections: 1},
		{name: "serial status carried by transport error", mode: "serial transport status", preflight: "read serial number", preflightErr: sim.ErrTransport, connections: 1},
		{name: "serial access denied", mode: "serial denied", preflight: "read serial number", preflightErr: iso7816.StatusError(iso7816.SwSecurityNotSatisfied), connections: 1},
		{name: "serial continuation rejects with absence", mode: "serial continuation status", preflight: "read serial number", preflightErr: iso7816.StatusError(iso7816.SwFileNotFound), connections: 1},
		{name: "serial select continuation rejects with unsupported", mode: "serial select continuation status", preflight: "select vendor application", preflightErr: iso7816.StatusError(iso7816.SwClaNotSupported), connections: 1},
		{name: "unattested serial selection", mode: "serial unattested", preflight: "serial command response is unverified", connections: 1},
		{name: "malformed serial APDU", mode: "serial short APDU", preflight: "response too short", connections: 1},
		{name: "malformed serial length", mode: "serial bad length", preflight: "serial number response length mismatch", connections: 1},
		{name: "malformed serial header", mode: "serial bad header", preflight: "unexpected serial number response header", connections: 1},
		{name: "malformed serial refusal", mode: "serial refusal with data", preflight: "read serial number", preflightErr: iso7816.StatusError(iso7816.SwFileNotFound), connections: 1},
		{name: "serial refusal with canceled context", mode: "serial canceled", preflight: "context canceled", preflightErr: context.Canceled, connections: 1},
		{name: "malformed success response", mode: "malformed", connections: 1, present: true},
		{name: "direct refusal", mode: "refusal", connections: 1},
		{name: "generation continuation not transmitted", mode: "continuation unsent", connections: 2, found: true, present: true},
		{name: "generation continuation rejected", mode: "continuation status", connections: 2, found: true, present: true},
		{name: "standard object remains", fault: sim.FaultDropAfterCommit, standard: true, connections: 2, present: true},
		{name: "mirror object remains", fault: sim.FaultDropAfterCommit, mirror: true, connections: 2, present: true},
		{name: "failed mirror continuation", fault: sim.FaultDropAfterCommit, mode: "mirror continuation", connections: 4, present: true},
		{name: "direct missing object statuses", fault: sim.FaultDropAfterCommit, mode: "absence statuses", connections: 2, found: true, present: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			image, err := catalog.Builtin().Image("fusion-public@1")
			if err != nil {
				t.Fatal(err)
			}
			credentials, err := sim.NewTestCredentials(image)
			if err != nil {
				t.Fatal(err)
			}
			device, err := sim.Create(t.Context(), store.NewMemory(), "fusion-lost-generation", image, credentials)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = device.Close() })
			reader := device.Info().ReaderName
			if tc.occupied {
				conn, err := device.Connect()
				if err != nil {
					t.Fatal(err)
				}
				session := adapters.NewSession(piv.NewClient(conn), adapters.WithReaderName(reader), adapters.WithManagementCredentials(piv.AlgAES128, credentials.MGM()))
				_, err = safenet.NewAdapter().GenerateKey(session, slot, piv.AlgRSA2048, 0, 0)
				_ = conn.Close()
				if err != nil {
					t.Fatal(err)
				}
			}
			if tc.fault != "" {
				if err := device.InjectFault(sim.Fault{Class: sim.CommandGenerateKey, Point: tc.fault, Occurrence: 1}); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var connections atomic.Int32
			var generationCommands, managementCommands, originalCloses int
			connect := func() piv.Card {
				conn, err := device.Connect()
				if err != nil {
					panic(err)
				}
				connection := int(connections.Add(1))
				close := func() error {
					err := conn.Close()
					if connection == 1 {
						originalCloses++
						return errors.Join(err, tc.closeErr)
					}
					return err
				}
				return &fusionGenerationTestCard{Card: conn, close: close, unattested: tc.mode == "serial unattested", transmit: func(raw []byte) ([]byte, error) {
					if connection > 1 {
						if raw[1] == 0xDB || raw[1] == 0x47 || raw[1] == 0x87 || raw[1] == 0x20 {
							t.Errorf("mutation or authentication on read-only connection: %02X", raw[1])
						}
						if connection <= 1+tc.unresponsive {
							return nil, sim.ErrTransport
						}
						if tc.mode == "replacement" && raw[1] == 0xCB {
							t.Error("slot read on a card with a different hardware serial")
						}
						return fusionGenerationTestProbe(conn, raw, tc.mode, tc.standard, tc.mirror)
					}
					if raw[1] == 0x47 {
						generationCommands++
					}
					if raw[1] == 0x87 || raw[1] == 0xDB {
						managementCommands++
					}
					return fusionGenerationTestExchange(conn, raw, tc.mode, cancel)
				}}
			}
			targets := NewTargetResolver(mutationTestCardContextFactory{builders: map[string]func() piv.Card{reader: connect}}, nil, strings.NewReader(""), nil)
			service := NewMutationService(targets, nil, strings.NewReader(hex.EncodeToString(credentials.MGM())+"\n"), nil)

			response, err := service.KeyGenerate(ctx, KeyGenerateRequest{
				Global: GlobalOptions{Reader: reader, NonInteractive: true, Trace: TraceAll}, Slot: slot,
				Algorithm: piv.AlgRSA2048, AlgorithmName: "rsa2048",
				ManagementKey: SecretRequest{Label: "management key", ReadFromStdin: true},
			})
			if got := int(connections.Load()); got != tc.connections || originalCloses != 1 {
				t.Fatalf("opened %d connections (want %d) and closed the original %d times (want 1)", got, tc.connections, originalCloses)
			}
			traceLines := TraceLinesFromError(err)
			if err == nil {
				traceLines = response.traceLines
			}
			trace := strings.Join(traceLines, "\n")
			if strings.Contains(trace, "APDU -> 02 a4 04 00") || strings.Contains(trace, "APDU -> 82 ca 01 04") {
				t.Fatalf("trace included the hardware serial exchange: %s", trace)
			}
			if tc.preflight != "" {
				if err == nil || !strings.Contains(err.Error(), tc.preflight) ||
					tc.preflightErr != nil && !errors.Is(err, tc.preflightErr) ||
					generationCommands != 0 || managementCommands != 0 {
					t.Fatalf("preflight error = %v, generation commands = %d, management commands = %d", err, generationCommands, managementCommands)
				}
				return
			}
			if tc.success {
				if err != nil || !response.Result.(MutationResult).Changed {
					t.Fatalf("generation response = %+v, error = %v", response.Result, err)
				}
			} else {
				var mutation *adapters.SlotMutationError
				stage := adapters.StageGenerateKey
				if tc.mode == "malformed" {
					stage = "decode generated public key"
				}
				if !errors.As(err, &mutation) || mutation.Stage != stage || tc.fault != "" && !errors.Is(err, sim.ErrTransport) {
					t.Fatalf("generation error = %v, expected stage %q and underlying fault %q", err, stage, tc.fault)
				}
				notSent := tc.fault == sim.FaultRejectBefore
				mayHaveChanged := !notSent && tc.mode != "refusal"
				if errors.Is(err, iso7816.ErrNotTransmitted) != notSent || mutation.PrivateKeyMayHaveChanged != mayHaveChanged {
					t.Fatalf("generation has incorrect transmission evidence: %v", err)
				}
				mapped := (&ErrorMapper{}).Map(err)
				if mapped.Code != "partial-failure" || mapped.ExitCode != 7 ||
					strings.Contains(mapped.Message, "both public objects are empty") != tc.found ||
					strings.Contains(mapped.Message, "may predate this attempt") != tc.found ||
					strings.Contains(mapped.Hint, "key delete") || strings.Contains(mapped.Message, "response was lost") {
					t.Fatalf("mapped error = %+v", mapped)
				}
				if tc.closeErr != nil {
					if !errors.Is(err, tc.closeErr) ||
						!strings.Contains(mapped.Message, "Closing the original card connection failed") ||
						!strings.Contains(mapped.Message, "read-only inspection was skipped") ||
						!strings.Contains(mapped.Hint, "piv slot show 9a") ||
						strings.Contains(mapped.Message+mapped.Hint, tc.closeErr.Error()) {
						t.Fatalf("cleanup failure lost a cause or disclosed private details: %v, hint %q", mapped, mapped.Hint)
					}
				}
			}
			if generationCommands != 1 || managementCommands != 4 && !tc.success {
				t.Fatalf("generation commands = %d, management commands = %d", generationCommands, managementCommands)
			}

			if !strings.Contains(trace, "APDU -> 00 47") {
				t.Fatalf("generation trace omitted the command: %s", trace)
			}
			conn, err := device.Connect()
			if err != nil {
				t.Fatal(err)
			}
			session := adapters.NewSession(piv.NewClient(conn), adapters.WithReaderName(reader))
			defer func() { _ = conn.Close() }()
			state, err := safenet.NewAdapter().FusionSlotStatus(session, slot)
			if err != nil || (state == adapters.SlotStatePresent) != tc.present {
				t.Fatalf("generation metadata = %v, %v, want present = %t", state, err, tc.present)
			}
		})
	}
}

func fusionGenerationTestExchange(conn piv.Card, raw []byte, mode string, cancel context.CancelFunc) ([]byte, error) {
	switch raw[1] {
	case 0xA4:
		if raw[0] == 0x02 {
			switch mode {
			case "serial select unsupported":
				return []byte{0x68, 0x81}, nil
			case "serial select continuation status":
				return []byte{0x61, 0x01}, nil
			}
		}
	case 0xCA:
		switch mode {
		case "unknown serial":
			return []byte{0x01, 0x04, 0x00, 0x90, 0x00}, nil
		case "serial refused":
			return []byte{0x6A, 0x82}, nil
		case "serial transport error":
			return nil, sim.ErrTransport
		case "serial transport status":
			return nil, errors.Join(sim.ErrTransport, adapters.ErrSerialNumberUnsupported, iso7816.StatusError(iso7816.SwFileNotFound))
		case "serial denied":
			return []byte{0x69, 0x82}, nil
		case "serial continuation status":
			return []byte{0x61, 0x01}, nil
		case "serial short APDU":
			return []byte{0x90}, nil
		case "serial bad length":
			return []byte{0x01, 0x04, 0x02, 0x37, 0x90, 0x00}, nil
		case "serial bad header":
			return []byte{0x01, 0x05, 0x01, 0x37, 0x90, 0x00}, nil
		case "serial refusal with data":
			return []byte{0x37, 0x6A, 0x82}, nil
		case "serial canceled":
			cancel()
			return []byte{0x6A, 0x82}, nil
		}
	case 0x47:
		if mode == "refusal" {
			return []byte{0x6A, 0x80}, nil
		}
		reply, err := conn.Transmit(raw)
		if mode == "canceled" {
			cancel()
		}
		if err == nil {
			switch mode {
			case "malformed":
				return []byte{0x53, 0x00, 0x90, 0x00}, nil
			case "continuation unsent", "continuation status":
				return []byte{0x61, 0x01}, nil
			}
		}
		return reply, err
	case 0xC0:
		switch mode {
		case "continuation unsent":
			return nil, iso7816.ErrNotTransmitted
		case "continuation status", "serial continuation status":
			return []byte{0x6A, 0x82}, nil
		case "serial select continuation status":
			return []byte{0x6E, 0x00}, nil
		}
	}
	return conn.Transmit(raw)
}

func fusionGenerationTestProbe(conn piv.Card, raw []byte, mode string, standard, mirror bool) ([]byte, error) {
	switch {
	case bytes.HasPrefix(raw, []byte{0x00, 0xCB, 0x3F, 0xFF, 0x05, 0x5C, 0x03, 0x5F, 0xC1, 0x05}):
		if mode == "absence statuses" {
			return []byte{0x6A, 0x82}, nil
		}
		if standard {
			return []byte{0x53, 0x01, 0x7F, 0x90, 0x00}, nil
		}
	case bytes.HasPrefix(raw, []byte{0x00, 0xCB, 0x3F, 0xFF, 0x05, 0x5C, 0x03, 0xFF, 0xF3, 0x05}):
		switch mode {
		case "absence statuses":
			return []byte{0x6A, 0x88}, nil
		case "mirror continuation":
			return []byte{0x61, 0x01}, nil
		}
		if mirror {
			return []byte{0x53, 0x01, 0x7F, 0x90, 0x00}, nil
		}
	case raw[1] == 0xC0 && mode == "mirror continuation":
		return []byte{0x6A, 0x80}, nil
	case raw[1] == 0xCA && mode == "replacement":
		reply, err := conn.Transmit(raw)
		if err == nil && len(reply) > 5 {
			reply[3] ^= 1
		}
		return reply, err
	}
	return conn.Transmit(raw)
}
