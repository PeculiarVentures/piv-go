package main

import (
	"bytes"
	"context"
	"crypto"
	"errors"
	"fmt"
	"math"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/safenet"
	adapterslots "github.com/PeculiarVentures/piv-go/adapters/slots"
	"github.com/PeculiarVentures/piv-go/internal/operation"
	"github.com/PeculiarVentures/piv-go/internal/operationbridge"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

const (
	labelTag   = 0x5FFF12
	pinMetaTag = 0xFF8180
	mgmMetaTag = 0xFF840B
)

var fusionSlots = [...]piv.Slot{
	piv.SlotAuthentication, piv.SlotSignature, piv.SlotKeyManagement, piv.SlotCardAuth,
	0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8A, 0x8B,
	0x8C, 0x8D, 0x8E, 0x8F, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95,
}

func inventorySlotTags(slot piv.Slot) (metadata, standard, mirror uint) {
	standard, _ = piv.ObjectIDForSlot(slot)
	switch slot {
	case piv.SlotAuthentication:
		return 0xFF900A, standard, 0xFFF305
	case piv.SlotSignature:
		return 0xFF900C, standard, 0xFFF30A
	case piv.SlotKeyManagement:
		return 0xFF900D, standard, 0xFFF30B
	case piv.SlotCardAuth:
		return 0xFF900E, standard, 0xFFF301
	case 0x82:
		return 0xFF9010, standard, 0xFFF30E
	case 0x83:
		return 0xFF9011, standard, 0xFFF327
	default:
		return 0xFF9010 + uint(slot-0x82), standard, 0xFFF310 + uint(slot-0x84)
	}
}

type readReply struct {
	data []byte
	sw   uint16
}

func inventoryRead(client *piv.Client, cmd *iso7816.Command, tag uint) (readReply, error) {
	read, evidence := operationbridge.WithCommandEvidence(client, operation.Step{Role: operation.Read, Object: tag})
	resp, err := read.Execute(cmd)
	if err != nil {
		return readReply{}, classifyFailure(err)
	}
	if !evidence.SuccessfulResponse() {
		if _, direct := evidence.DirectResponse(); !direct || resp.IsSuccess() {
			return readReply{}, qualifyFailure("VERIFICATION", "card read response could not be attested")
		}
	}
	return readReply{data: resp.Data, sw: resp.StatusWord()}, nil
}

func inventoryMetadata(client *piv.Client, tag uint) (readReply, error) {
	return inventoryRead(client, &iso7816.Command{
		Cla: 0x81, Ins: 0xCB, P1: 0x3F, P2: 0xFF,
		Data: iso7816.EncodeTLV(0x4D, iso7816.EncodeTag(tag)), Le: 256,
	}, tag)
}

func inventoryPublic(client *piv.Client, tag uint, le int) (readReply, error) {
	return inventoryRead(client, &iso7816.Command{
		Ins: 0xCB, P1: 0x3F, P2: 0xFF, Data: iso7816.EncodeTLV(0x5C, iso7816.EncodeTag(tag)), Le: le,
	}, tag)
}

type inventoryProfile struct {
	Admin string `json:"admin"`
	Label string `json:"label_class,omitempty"`
}

func verifyInventoryIdentity(client *piv.Client, serial *[]byte) error {
	selected, err := inventoryRead(client, &iso7816.Command{Cla: 0x02, Ins: 0xA4, P1: 0x04, Le: -1}, 0)
	if err != nil {
		return err
	}
	if selected.sw != iso7816.SwSuccess {
		return qualifyFailure("IDENTITY", "vendor identity applet selection failed")
	}
	reply, err := inventoryRead(client, &iso7816.Command{Cla: 0x82, Ins: 0xCA, P1: 0x01, P2: 0x04, Le: 0}, 0)
	if err != nil {
		return err
	}
	data := reply.data
	if reply.sw != iso7816.SwSuccess || len(data) <= 3 || data[0] != 0x01 || data[1] != 0x04 ||
		int(data[2]) != len(data)-3 || len(bytes.Trim(data[3:], "\x00 ")) == 0 {
		return qualifyFailure("IDENTITY", "card identity could not be established")
	}
	if len(*serial) == 0 {
		*serial = bytes.Clone(data[3:])
	} else if !bytes.Equal(*serial, data[3:]) {
		return qualifyFailure("IDENTITY", "card identity changed")
	}
	return nil
}

func readInventoryProfile(client *piv.Client, includeLabel bool) (inventoryProfile, error) {
	profile := inventoryProfile{Admin: "unverified"}
	admin := []byte{0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x02, 0x00}
	selected, err := inventoryRead(client, &iso7816.Command{Cla: 0x01, Ins: 0xA4, P1: 0x04, Data: admin, Le: -1}, 0)
	if err != nil {
		return profile, err
	}
	if selected.sw == iso7816.SwSuccess {
		version, err := inventoryRead(client, &iso7816.Command{Cla: 0x81, Ins: 0xCB, P1: 0xDF, P2: 0x30, Le: 8}, 0xDF30)
		if err != nil {
			return profile, err
		}
		if version.sw == iso7816.SwSuccess && bytes.Equal(version.data, iso7816.EncodeTLV(0xDF30, []byte("v4.00"))) {
			profile.Admin = "v4.00"
		}
	}
	if includeLabel {
		label, err := inventoryPublic(client, labelTag, 5)
		if err != nil {
			return profile, err
		}
		switch {
		case label.sw != iso7816.SwSuccess:
			profile.Label = "unavailable"
		case isFusionNFCLabel(label.data):
			profile.Label = "Fusion NFC PIV"
		default:
			profile.Label = "other"
		}
	}
	return profile, nil
}

func isFusionNFCLabel(data []byte) bool {
	exact := func(value []byte) bool {
		label := bytes.TrimSpace(bytes.Trim(value, "\x00"))
		return bytes.Equal(label, []byte("Token Fusion NFC PIV")) || bytes.Equal(label, []byte("eToken Fusion NFC PIV"))
	}
	if exact(data) {
		return true
	}
	for index := 0; index+5 <= len(data); index++ {
		if !bytes.Equal(data[index:index+4], []byte{0x80, 0x00, 0x11, 0x01}) {
			continue
		}
		end := index + 5 + int(data[index+4])
		return end <= len(data) && exact(data[index+5:end])
	}
	return false
}

type retryLimit struct{ Max, Left int }
type retryLimits struct{ PIN, MGM retryLimit }

func (limits retryLimits) full() bool {
	return limits.PIN.Max > 0 && limits.PIN.Max == limits.PIN.Left && limits.MGM.Max > 0 && limits.MGM.Max == limits.MGM.Left
}

func readRetryLimits(client *piv.Client) (retryLimits, error) {
	var limits retryLimits
	for _, counter := range []struct {
		tag   uint
		max   int
		value *retryLimit
	}{{pinMetaTag, 1, &limits.PIN}, {mgmMetaTag, 8, &limits.MGM}} {
		reply, err := inventoryMetadata(client, counter.tag)
		if err != nil {
			return limits, err
		}
		if reply.sw != iso7816.SwSuccess {
			continue
		}
		fields, err := inventoryFields(reply.data, true)
		if err != nil {
			continue
		}
		maximum, maxOK := inventoryField(fields, 0x9A, counter.max)
		remaining, leftOK := inventoryField(fields, 0x9B, counter.max)
		if !maxOK || !leftOK || maximum <= 0 || remaining > maximum {
			continue
		}
		*counter.value = retryLimit{Max: maximum, Left: remaining}
	}
	return limits, nil
}

func inventoryFields(data []byte, includeA0 bool) ([]*iso7816.TLV, error) {
	root, err := iso7816.ParseAllTLV(data)
	if err != nil {
		return nil, err
	}
	fields := root
	for _, field := range root {
		if field.Tag != 0xE2 {
			continue
		}
		inner, err := iso7816.ParseAllTLV(field.Value)
		if err != nil {
			return nil, err
		}
		fields = append(fields, inner...)
		for _, template := range inner {
			if template.Tag != 0xA1 && (template.Tag != 0xA0 || !includeA0) {
				continue
			}
			nested, err := iso7816.ParseAllTLV(template.Value)
			if err != nil {
				return nil, err
			}
			fields = append(fields, nested...)
		}
	}
	return fields, nil
}

func inventoryField(fields []*iso7816.TLV, tag uint, width int) (int, bool) {
	value, found := 0, false
	for _, field := range fields {
		if field.Tag != tag {
			continue
		}
		if found || len(field.Value) == 0 || len(field.Value) > width {
			return 0, false
		}
		found = true
		for _, octet := range field.Value {
			if value > (math.MaxInt-int(octet))/256 {
				return 0, false
			}
			value = value*256 + int(octet)
		}
	}
	return value, found
}

type slotMetadata struct {
	type83, status8A, algorithm80, state9D byte
}

type slotObservation struct {
	slot                                piv.Slot
	metadataTag, standardTag, mirrorTag uint
	metadata, standard, mirror          readReply
	keyMetadata                         *slotMetadata
}

func readSlotObservation(client *piv.Client, slot piv.Slot) (slotObservation, error) {
	object := slotObservation{slot: slot}
	object.metadataTag, object.standardTag, object.mirrorTag = inventorySlotTags(slot)
	var err error
	object.metadata, err = inventoryMetadata(client, object.metadataTag)
	if err != nil {
		return object, err
	}
	object.standard, err = inventoryPublic(client, object.standardTag, 256)
	if err != nil {
		return object, err
	}
	object.mirror, err = inventoryPublic(client, object.mirrorTag, 256)
	if err != nil {
		return object, err
	}
	if object.metadata.sw == iso7816.SwSuccess {
		object.keyMetadata = parseSlotMetadata(object.metadata.data, slot)
	}
	return object, nil
}

func parseSlotMetadata(data []byte, slot piv.Slot) *slotMetadata {
	fields, err := inventoryFields(data, false)
	if err != nil {
		return nil
	}
	ref, refOK := inventoryField(fields, 0x83, 1)
	status, statusOK := inventoryField(fields, 0x8A, 1)
	alg, algOK := inventoryField(fields, 0x80, 1)
	state, stateOK := inventoryField(fields, 0x9D, 1)
	if !refOK || ref != int(slot) || !statusOK || !algOK || !stateOK {
		return nil
	}
	return &slotMetadata{byte(ref), byte(status), byte(alg), byte(state)}
}

func (o slotObservation) empty() bool {
	return o.keyMetadata != nil && *o.keyMetadata == (slotMetadata{byte(o.slot), 0x03, 0xFF, 0x00}) &&
		o.standard.emptyPublic() && o.mirror.emptyPublic()
}

func (r readReply) emptyPublic() bool {
	switch r.sw {
	case iso7816.SwSuccess:
		return len(r.data) == 2 && r.data[0] == 0x53 && r.data[1] == 0x00
	case iso7816.SwFileNotFound, iso7816.SwWrongData, iso7816.SwReferencedDataNotFound:
		return len(r.data) == 0
	default:
		return false
	}
}

func (o slotObservation) comparable() bool {
	m := o.keyMetadata
	known := m != nil && (*m == (slotMetadata{byte(o.slot), 0x03, 0xFF, 0x00}) ||
		m.status8A == 0x05 && m.algorithm80 != 0xFF && (m.state9D == 0x00 || m.state9D == 0x55 || m.state9D == 0xAA))
	return known &&
		(o.standard.sw == iso7816.SwSuccess || o.standard.emptyPublic()) &&
		(o.mirror.sw == iso7816.SwSuccess || o.mirror.emptyPublic())
}

func (o slotObservation) conflictingPublic() bool {
	standard, standardOK := observedPublicKey(o.standard)
	mirror, mirrorOK := observedPublicKey(o.mirror)
	if !standardOK || !mirrorOK {
		return true
	}
	if standard.PublicKey != nil && mirror.PublicKey != nil && !piv.PublicKeysEqual(standard.PublicKey, mirror.PublicKey) {
		return true
	}
	return standard.CertDER != nil && mirror.CertDER != nil && !bytes.Equal(standard.CertDER, mirror.CertDER)
}

func sameSlotObservation(a, b slotObservation) bool {
	return a.slot == b.slot &&
		a.metadata.sw == b.metadata.sw && bytes.Equal(a.metadata.data, b.metadata.data) &&
		a.standard.sw == b.standard.sw && bytes.Equal(a.standard.data, b.standard.data) &&
		a.mirror.sw == b.mirror.sw && bytes.Equal(a.mirror.data, b.mirror.data)
}

type objectEvidence struct {
	Tag            string `json:"tag"`
	SW             string `json:"sw"`
	Length         int    `json:"length"`
	Type           string `json:"type,omitempty"`
	TemplateLength int    `json:"declared_7f49_length,omitempty"`
	ActualLength   int    `json:"actual_7f49_length,omitempty"`
}

type snapshotEvidence struct {
	Step        string         `json:"step"`
	Slot        string         `json:"slot"`
	Metadata    objectEvidence `json:"metadata"`
	Standard    objectEvidence `json:"standard"`
	Mirror      objectEvidence `json:"mirror"`
	Ref         string         `json:"83,omitempty"`
	Status      string         `json:"8a,omitempty"`
	Algorithm   string         `json:"80,omitempty"`
	Origin      string         `json:"9d,omitempty"`
	Empty       bool           `json:"empty"`
	SDKPublic   string         `json:"sdk_public,omitempty"`
	SDKMetadata string         `json:"sdk_metadata,omitempty"`
}

func (o slotObservation) evidence(step string) snapshotEvidence {
	evidence := snapshotEvidence{
		Step: step, Slot: o.slot.String(), Empty: o.empty(),
		Metadata: objectEvidence{Tag: fmt.Sprintf("%06X", o.metadataTag), SW: fmt.Sprintf("%04X", o.metadata.sw), Length: len(o.metadata.data)},
		Standard: o.standard.publicEvidence(o.standardTag), Mirror: o.mirror.publicEvidence(o.mirrorTag),
	}
	if m := o.keyMetadata; m != nil {
		evidence.Ref = fmt.Sprintf("%02X", m.type83)
		evidence.Status = fmt.Sprintf("%02X", m.status8A)
		evidence.Algorithm = fmt.Sprintf("%02X", m.algorithm80)
		evidence.Origin = fmt.Sprintf("%02X", m.state9D)
	}
	return evidence
}

func (r readReply) publicEvidence(tag uint) objectEvidence {
	e := objectEvidence{Tag: fmt.Sprintf("%06X", tag), SW: fmt.Sprintf("%04X", r.sw), Length: len(r.data), Type: "unavailable"}
	switch {
	case r.emptyPublic():
		e.Type = "empty"
	case r.sw == iso7816.SwSuccess:
		d, valid := observedPublicKey(r)
		switch {
		case !valid:
			e.Type = "unclassified"
		case d.CertState == adapters.SlotStatePresent:
			e.Type = "certificate"
		case d.PublicKeySource == adapters.PublicKeySourceStoredTemplate:
			e.Type = "public-template"
		default:
			e.Type = "unclassified"
		}
		e.TemplateLength, e.ActualLength = templateLengths(r.data)
	}
	return e
}

func templateLengths(data []byte) (int, int) {
	outer, rest, err := iso7816.ParseTLV(data)
	if err != nil || outer.Tag != 0x53 || len(rest) != 0 {
		return 0, 0
	}
	template, rest, err := iso7816.ParseTLV(outer.Value)
	if err != nil || template.Tag != 0x7F49 {
		return 0, 0
	}
	length := len(template.Value)
	// A vendor RSA template can advertise a length two bytes short. The
	// final two exponent bytes then precede the public-object trailer.
	if vendorShortRSATemplate(data) && bytes.Equal(rest, []byte{0x00, 0x01, 0x71, 0x01, 0x00, 0xFE, 0x00}) &&
		bytes.HasSuffix(template.Value, []byte{0x82, 0x03, 0x01}) {
		return length, length + 2
	}
	return length, length
}

func vendorShortRSATemplate(data []byte) bool {
	switch len(data) {
	case 279:
		return bytes.HasPrefix(data, []byte{0x53, 0x82, 0x01, 0x13, 0x7F, 0x49, 0x82, 0x01, 0x07, 0x81, 0x82, 0x01, 0x00}) &&
			data[13]&0x80 != 0
	case 407:
		return bytes.HasPrefix(data, []byte{0x53, 0x82, 0x01, 0x93, 0x7F, 0x49, 0x82, 0x01, 0x87, 0x81, 0x82, 0x01, 0x80}) &&
			data[13]&0x80 != 0
	default:
		return false
	}
}

func sdkInventoryEvidence(a *safenet.Adapter, session *adapters.Session, o slotObservation, evidence *snapshotEvidence) {
	state, err := a.FusionSlotStatus(session, o.slot)
	switch {
	case err != nil || o.keyMetadata == nil:
		evidence.SDKMetadata = "unverified"
	case state == adapters.SlotStateAbsent && o.keyMetadata.status8A == 0x03:
		evidence.SDKMetadata = "match"
	case state == adapters.SlotStatePresent && o.keyMetadata.status8A == 0x05:
		evidence.SDKMetadata = "match"
	default:
		evidence.SDKMetadata = "mismatch"
	}
	d, err := a.DescribeSlot(session, o.slot)
	if err != nil || d.PublicKeyError != nil {
		evidence.SDKPublic = "unverified"
		return
	}
	evidence.SDKPublic = compareInventoryPublic(d, o, evidence)
}

func compareInventoryPublic(d adapters.SlotDescription, o slotObservation, e *snapshotEvidence) string {
	if d.PublicKey == nil && o.standard.emptyPublic() && o.mirror.emptyPublic() {
		return "match-empty"
	}
	if d.PublicKey == nil {
		return "mismatch"
	}
	recovered := false
	for _, view := range []struct {
		r readReply
		e objectEvidence
	}{{o.standard, e.Standard}, {o.mirror, e.Mirror}} {
		if view.r.emptyPublic() {
			continue
		}
		public, ok := observedPublicKey(view.r)
		if !ok || public.PublicKey == nil || !piv.PublicKeysEqual(d.PublicKey, public.PublicKey) {
			return "mismatch"
		}
		recovered = recovered || view.e.TemplateLength > 0 && view.e.ActualLength == view.e.TemplateLength+2
	}
	if recovered {
		return "sdk-recovers-vendor-rsa-template"
	}
	return "match-key"
}

func observedPublicKey(reply readReply) (adapters.SlotDescription, bool) {
	if reply.emptyPublic() {
		return adapters.SlotDescription{CertState: adapters.SlotStateAbsent}, true
	}
	if reply.sw != iso7816.SwSuccess {
		return adapters.SlotDescription{}, false
	}
	data := reply.data
	declared, actual := templateLengths(data)
	if declared > 0 && actual == declared+2 {
		// Correct the nested length only for the exact observed vendor layout.
		data = bytes.Clone(data)
		data[8] += 2
	}
	d := adapterslots.DescribeDataObject(data, nil)
	return d, d.PublicKeyError == nil
}

func verifyOwnedPublic(observed slotObservation, public crypto.PublicKey, certificate []byte) error {
	standard, standardOK := observedPublicKey(observed.standard)
	mirror, mirrorOK := observedPublicKey(observed.mirror)
	if !standardOK || !mirrorOK {
		return qualifyFailure("VERIFICATION", "one or both target public views could not be verified")
	}
	present := false
	for _, view := range []adapters.SlotDescription{standard, mirror} {
		if view.PublicKey != nil {
			if !piv.PublicKeysEqual(view.PublicKey, public) {
				return qualifyFailure("VERIFICATION", "a target public view has a different public key")
			}
			present = true
		}
		switch {
		case certificate == nil && view.CertState != adapters.SlotStateAbsent:
			return qualifyFailure("VERIFICATION", "a target public view contains an unexpected certificate")
		case view.CertState == adapters.SlotStatePresent && !bytes.Equal(view.CertDER, certificate):
			return qualifyFailure("VERIFICATION", "a target public view contains different certificate bytes")
		}
	}
	if !present {
		return qualifyFailure("VERIFICATION", "target public key is absent")
	}
	if certificate != nil && !bytes.Equal(standard.CertDER, certificate) {
		return qualifyFailure("VERIFICATION", "standard target certificate bytes differ")
	}
	if certificate == nil && standard.PublicKeySource != adapters.PublicKeySourceStoredTemplate &&
		mirror.PublicKeySource != adapters.PublicKeySourceStoredTemplate {
		return qualifyFailure("VERIFICATION", "independent public key template could not be verified")
	}
	return nil
}

func withInventoryConnection(cfg runConfig, tc testCase, callback func(*adapters.Session, *guard) error) (mgm int, err error) {
	card, err := cfg.Open()
	if err != nil {
		return 0, qualifyFailure("TRANSPORT", "opening a fresh card connection failed")
	}
	g := newGuard(card, tc, cfg.Emit)
	defer func() {
		mgm = g.authCount()
		if closeErr := g.Close(); closeErr != nil && err == nil {
			err = classifyFailure(closeErr)
		}
	}()
	session := adapters.NewSession(piv.NewClient(g), adapters.WithReaderName(cfg.Reader))
	err = session.WithTransactionContext(context.Background(), func(scoped *adapters.Session) error {
		return callback(scoped, g)
	})
	var end *piv.TransactionEndError
	if g.authRejected() && !errors.As(err, &end) && !errors.Is(err, errGuardTrace) && !errors.Is(err, errGuardTransport) {
		return mgm, qualifyFailure("AUTHORIZATION", "the card rejected a planned credential presentation")
	}
	if err == nil && g.halted() {
		err = qualifyFailure("GUARD", "transport guard halted the connection")
	}
	if err == nil {
		return mgm, nil
	}
	return mgm, classifyFailure(err)
}
