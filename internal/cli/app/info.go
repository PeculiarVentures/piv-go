package app

import (
	"bytes"
	"context"
	"crypto"
	"encoding/base64"
	"errors"
	"math/big"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/PeculiarVentures/piv-go/adapters"
	adaptersadmin "github.com/PeculiarVentures/piv-go/adapters/admin"
	"github.com/PeculiarVentures/piv-go/adapters/safenet"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

// InfoRequest configures the piv info command.
type InfoRequest struct {
	Global   GlobalOptions
	Sections []string
}

// SlotRequest configures slot inspection commands.
type SlotRequest struct {
	Global GlobalOptions
	Slot   piv.Slot
}

// ExportRequest configures artifact export commands.
type ExportRequest struct {
	Global GlobalOptions
	Slot   piv.Slot
	Format string
	Out    string
}

// StatusRequest configures PIN and PUK status reads.
type StatusRequest struct {
	Global GlobalOptions
}

// InfoService exposes the read-only command surface.
type InfoService struct {
	targets *TargetResolver
}

// NewInfoService creates a new read-only service layer.
func NewInfoService(targets *TargetResolver) *InfoService {
	return &InfoService{targets: targets}
}

// Devices lists visible readers and PIV readiness.
func (s *InfoService) Devices(ctx context.Context, global GlobalOptions) (response Response, err error) {
	devices, err := s.targets.Discover(ctx)
	if err != nil {
		return Response{}, err
	}
	return Response{
		Command: "devices",
		Target:  TargetSummary{},
		Result:  DevicesResult{Devices: devices},
	}, nil
}

// Info gathers a multi-section token summary.
func (s *InfoService) Info(ctx context.Context, request InfoRequest) (response Response, err error) {
	sections, err := normalizeInfoSections(request.Sections)
	if err != nil {
		return Response{}, err
	}
	target, err := s.targets.Resolve(ctx, request.Global)
	if err != nil {
		return Response{}, err
	}
	// attachResolveTrace carries the collected APDU/operation trace on every
	// failure below so diagnostics reach stderr (or the trace file) instead
	// of being dropped with the empty error response.
	defer func() {
		if err != nil {
			err = WithTrace(err, target.TraceLines())
		}
	}()
	defer func() {
		_ = target.Close()
	}()

	result := InfoResult{}
	warnings := make([]Warning, 0)
	capabilityReport := adapters.ReportCapabilities(target.Runtime.Adapter)

	if sections["summary"] {
		if label, readErr := adapters.ReadTokenLabel(target.Runtime); readErr == nil {
			result.Label = sanitizeDisplayBytes([]byte(label))
		} else if !errors.Is(readErr, adapters.ErrTokenLabelUnsupported) {
			warnings = append(warnings, Warning{Code: "label-read-failed", Message: readErr.Error()})
		}
		if serial, readErr := adapters.ReadSerialNumber(target.Runtime); readErr == nil {
			result.Serial = formatSerial(target.Runtime.Adapter, serial)
		} else if !errors.Is(readErr, adapters.ErrSerialNumberUnsupported) {
			warnings = append(warnings, Warning{Code: "serial-read-failed", Message: readErr.Error()})
		}
		if chuid, readErr := adapters.ReadCHUID(target.Runtime); readErr == nil {
			result.CHUID = chuid
		} else if !isCHUIDNotFound(target.Runtime.Adapter, readErr) {
			warnings = append(warnings, Warning{Code: "chuid-read-failed", Message: readErr.Error()})
		}
	}

	var slots []SlotView
	if sections["slots"] || sections["summary"] {
		slots, err = describePrimarySlots(ctx, target)
		if err != nil {
			return Response{}, err
		}
		if sections["slots"] {
			result.Slots = slots
		}
	}

	if sections["capabilities"] {
		result.Capabilities = buildCapabilityViews(capabilityReport, target.Runtime.Adapter)
	}

	if sections["credentials"] {
		result.Credentials = s.readCredentialStatuses(target.Runtime, capabilityReport, &warnings)
	}

	result.State = deriveTokenState(target.Runtime, slots, capabilityReport)
	response = Response{
		Command:  "info",
		Target:   target.Summary,
		Result:   result,
		Warnings: warnings,
	}
	response.traceLines = target.TraceLines()
	return response, nil
}

func isCHUIDNotFound(adapter adapters.Adapter, err error) bool {
	if _, ok := adapter.(*safenet.Adapter); ok {
		return safenet.IsCHUIDNotFound(err)
	}
	return iso7816.IsStatus(err, iso7816.SwFileNotFound) || iso7816.IsStatus(err, iso7816.SwReferencedDataNotFound)
}

func formatSerial(adapter adapters.Adapter, serial []byte) string {
	if adapter != nil && strings.EqualFold(adapter.Name(), "yubikey") {
		return new(big.Int).SetBytes(serial).String()
	}
	return strings.ToUpper(strings.TrimSpace(sanitizeDisplayBytes(serial)))
}

func sanitizeDisplayBytes(data []byte) string {
	data = bytes.Trim(data, "\x00")
	if utf8.Valid(data) {
		return strings.TrimSpace(string(data))
	}
	filtered := make([]byte, 0, len(data))
	for _, b := range data {
		if b >= 0x20 && b <= 0x7e {
			filtered = append(filtered, b)
		}
	}
	return strings.TrimSpace(string(filtered))
}

// SlotList lists the primary user slots.
func (s *InfoService) SlotList(ctx context.Context, global GlobalOptions) (response Response, err error) {
	target, err := s.targets.Resolve(ctx, global)
	if err != nil {
		return Response{}, err
	}
	// attachResolveTrace carries the collected APDU/operation trace on every
	// failure below so diagnostics reach stderr (or the trace file) instead
	// of being dropped with the empty error response.
	defer func() {
		if err != nil {
			err = WithTrace(err, target.TraceLines())
		}
	}()
	defer func() {
		_ = target.Close()
	}()

	slots, err := describePrimarySlots(ctx, target)
	if err != nil {
		return Response{}, err
	}
	response = Response{
		Command: "slot-list",
		Target:  target.Summary,
		Result:  SlotListResult{Slots: slots},
	}
	response.traceLines = target.TraceLines()
	return response, nil
}

// SlotShow displays one slot in detail.
func (s *InfoService) SlotShow(ctx context.Context, request SlotRequest) (response Response, err error) {
	target, err := s.targets.Resolve(ctx, request.Global)
	if err != nil {
		return Response{}, err
	}
	// attachResolveTrace carries the collected APDU/operation trace on every
	// failure below so diagnostics reach stderr (or the trace file) instead
	// of being dropped with the empty error response.
	defer func() {
		if err != nil {
			err = WithTrace(err, target.TraceLines())
		}
	}()
	defer func() {
		_ = target.Close()
	}()

	if err := requireFusionForRetiredSlot(target.Runtime, request.Slot); err != nil {
		return Response{}, err
	}
	slot, err := describeSelectedSlot(ctx, target, request.Slot, true)
	if err != nil {
		return Response{}, err
	}
	response = Response{
		Command: "slot-show",
		Target:  target.Summary,
		Result:  SlotShowResult{Slot: slot},
	}
	response.traceLines = target.TraceLines()
	return response, nil
}

// CertExport exports a slot certificate in PEM or DER format.
func (s *InfoService) CertExport(ctx context.Context, request ExportRequest) (response Response, err error) {
	target, err := s.targets.Resolve(ctx, request.Global)
	if err != nil {
		return Response{}, err
	}
	// attachResolveTrace carries the collected APDU/operation trace on every
	// failure below so diagnostics reach stderr (or the trace file) instead
	// of being dropped with the empty error response.
	defer func() {
		if err != nil {
			err = WithTrace(err, target.TraceLines())
		}
	}()
	defer func() {
		_ = target.Close()
	}()

	if err := requireFusionForRetiredSlot(target.Runtime, request.Slot); err != nil {
		return Response{}, err
	}
	var certData []byte
	err = target.withTransaction(ctx, func(runtime *adapters.Runtime) error {
		var err error
		certData, err = readCertificate(runtime, request.Slot)
		return err
	})
	if err != nil {
		if piv.IsRetiredSlot(request.Slot) {
			status, direct := err.(interface{ StatusWord() uint16 })
			return Response{}, fusionRetiredPublicReadError(err, request.Slot, "certificate", direct && status.StatusWord() == iso7816.SwFileNotFound)
		}
		if iso7816.IsStatus(err, iso7816.SwFileNotFound) || iso7816.IsStatus(err, iso7816.SwReferencedDataNotFound) {
			return Response{}, NotFoundError("the requested certificate is not present", "inspect slot state with piv slot show <slot>", err)
		}
		return Response{}, err
	}
	format := request.Format
	if format == "" {
		format = request.Global.DefaultCertFmt
	}
	if format == "" {
		format = "pem"
	}
	encoded, err := EncodeCertificate(certData, format)
	if err != nil {
		return Response{}, err
	}
	result := ArtifactResult{Kind: "certificate", Format: strings.ToLower(format), Size: len(encoded)}
	if request.Out != "" {
		if err := os.WriteFile(request.Out, encoded, 0o644); err != nil {
			return Response{}, IOError("unable to write certificate output", "check the output path and permissions", err)
		}
		result.Path = request.Out
	} else if request.Global.JSON {
		if strings.EqualFold(format, "der") {
			result.Data = base64.StdEncoding.EncodeToString(encoded)
			result.Encoding = "base64"
		} else {
			result.Data = string(encoded)
		}
	} else {
		result.Data = string(encoded)
	}
	response = Response{Command: "cert-export", Target: target.Summary, Result: result}
	if request.Out == "" {
		response.rawOutput = encoded
	}
	response.traceLines = target.TraceLines()
	return response, nil
}

// KeyPublic exports a public key in PEM or DER format. Opaque keys also
// support raw, base64, and hex output.
func (s *InfoService) KeyPublic(ctx context.Context, request ExportRequest) (response Response, err error) {
	target, err := s.targets.Resolve(ctx, request.Global)
	if err != nil {
		return Response{}, err
	}
	// attachResolveTrace carries the collected APDU/operation trace on every
	// failure below so diagnostics reach stderr (or the trace file) instead
	// of being dropped with the empty error response.
	defer func() {
		if err != nil {
			err = WithTrace(err, target.TraceLines())
		}
	}()
	defer func() {
		_ = target.Close()
	}()

	if err := requireFusionForRetiredSlot(target.Runtime, request.Slot); err != nil {
		return Response{}, err
	}
	var publicKey crypto.PublicKey
	err = target.withTransaction(ctx, func(runtime *adapters.Runtime) error {
		var err error
		publicKey, err = readPublicKey(runtime, request.Slot)
		return err
	})
	if err != nil {
		if piv.IsRetiredSlot(request.Slot) {
			return Response{}, fusionRetiredPublicReadError(err, request.Slot, "public key", errors.Is(err, piv.ErrPublicKeyNotFound))
		}
		if errors.Is(err, piv.ErrPublicKeyNotFound) || iso7816.IsStatus(err, iso7816.SwFileNotFound) || iso7816.IsStatus(err, iso7816.SwReferencedDataNotFound) {
			return Response{}, NotFoundError("the requested public key is not present", "inspect slot state with piv slot show <slot>", err)
		}
		return Response{}, err
	}
	format := request.Format
	if format == "" {
		format = request.Global.DefaultPublicFmt
	}
	if format == "" {
		format = "pem"
	}
	if _, ok := opaquePublicKeyAlgorithm(publicKey); ok && isOpaqueRawFormat(format) {
		return s.opaqueKeyResponse(target, request, publicKey, format)
	}
	encoded, err := EncodePublicKey(publicKey, format)
	if err != nil {
		return Response{}, err
	}
	result := ArtifactResult{Kind: "public-key", Format: strings.ToLower(format), Size: len(encoded)}
	if request.Out != "" {
		if err := os.WriteFile(request.Out, encoded, 0o644); err != nil {
			return Response{}, IOError("unable to write public key output", "check the output path and permissions", err)
		}
		result.Path = request.Out
	} else if request.Global.JSON {
		if strings.EqualFold(format, "der") {
			result.Data = base64.StdEncoding.EncodeToString(encoded)
			result.Encoding = "base64"
		} else {
			result.Data = string(encoded)
		}
	} else {
		result.Data = string(encoded)
	}
	response = Response{Command: "key-public", Target: target.Summary, Result: result}
	if request.Out == "" {
		response.rawOutput = encoded
	}
	response.traceLines = target.TraceLines()
	return response, nil
}

// isOpaqueRawFormat reports whether the requested public key format selects
// raw opaque bytes instead of PEM/DER.
func isOpaqueRawFormat(format string) bool {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "raw", "base64", "hex":
		return true
	default:
		return false
	}
}

func (s *InfoService) opaqueKeyResponse(target *ResolvedTarget, request ExportRequest, publicKey interface{}, format string) (response Response, err error) {
	var raw []byte
	switch key := publicKey.(type) {
	case *piv.OpaquePublicKey:
		if key == nil {
			return Response{}, NotFoundError("the requested public key is not present", "inspect slot state with piv slot show <slot>", nil)
		}
		raw = key.Raw
	case piv.OpaquePublicKey:
		raw = key.Raw
	default:
		return Response{}, UnsupportedError("the selected slot uses an opaque key without PEM or DER encoding support", "rerun with --format raw, base64, or hex for the opaque key bytes")
	}
	normalized := strings.ToLower(strings.TrimSpace(format))
	switch normalized {
	case "pem", "der":
		return Response{}, UnsupportedError("the selected slot uses an opaque key without PEM or DER encoding support", "rerun with --format raw, base64, or hex for the opaque key bytes")
	case "", "base64", "hex", "raw":
		if normalized == "" {
			normalized = "base64"
		}
	default:
		return Response{}, UsageError("unsupported public key format", "use pem, der, raw, base64, or hex (raw encodings for post-quantum keys)")
	}
	encoded, effectiveEncoding, err := EncodeBinary(raw, normalized)
	if err != nil {
		return Response{}, err
	}
	result := ArtifactResult{Kind: "public-key", Format: effectiveEncoding, Encoding: effectiveEncoding, Size: len(encoded)}
	if request.Out != "" {
		if err := os.WriteFile(request.Out, encoded, 0o644); err != nil {
			return Response{}, IOError("unable to write public key output", "check the output path and permissions", err)
		}
		result.Path = request.Out
	} else if request.Global.JSON {
		if effectiveEncoding == "raw" {
			result.Data = base64.StdEncoding.EncodeToString(raw)
			result.Encoding = "base64"
		} else {
			result.Data = strings.TrimSpace(string(encoded))
		}
	} else {
		result.Data = strings.TrimSpace(string(encoded))
	}
	response = Response{Command: "key-public", Target: target.Summary, Result: result}
	if request.Out == "" {
		response.rawOutput = encoded
	}
	response.traceLines = target.TraceLines()
	return response, nil
}

// Attest exports the attestation certificate for a slot key in PEM or DER
// format. Attestation is a read-only vendor operation: tokens without a
// KeyAttestationAdapter report it as unsupported.
func (s *InfoService) Attest(ctx context.Context, request ExportRequest) (response Response, err error) {
	if isAttestationSlot(request.Slot) {
		return Response{}, UnsupportedError("attestation is not supported for slot F9", "attest one of auth, sign, key-mgmt, or card-auth")
	}
	target, err := s.targets.Resolve(ctx, request.Global)
	if err != nil {
		return Response{}, err
	}
	// attachResolveTrace carries the collected APDU/operation trace on every
	// failure below so diagnostics reach stderr (or the trace file) instead
	// of being dropped with the empty error response.
	defer func() {
		if err != nil {
			err = WithTrace(err, target.TraceLines())
		}
	}()
	defer func() {
		_ = target.Close()
	}()

	attestationDER, err := attestKey(target.Runtime, request.Slot)
	if err != nil {
		return Response{}, err
	}
	format := request.Format
	if format == "" {
		format = request.Global.DefaultCertFmt
	}
	if format == "" {
		format = "pem"
	}
	encoded, err := EncodeCertificate(attestationDER, format)
	if err != nil {
		return Response{}, err
	}
	result := ArtifactResult{Kind: "attestation", Format: strings.ToLower(format), Size: len(encoded)}
	if request.Out != "" {
		if err := os.WriteFile(request.Out, encoded, 0o644); err != nil {
			return Response{}, IOError("unable to write attestation output", "check the output path and permissions", err)
		}
		result.Path = request.Out
	} else if request.Global.JSON {
		if strings.EqualFold(format, "der") {
			result.Data = base64.StdEncoding.EncodeToString(encoded)
			result.Encoding = "base64"
		} else {
			result.Data = string(encoded)
		}
	} else {
		result.Data = string(encoded)
	}
	response = Response{Command: "key-attest", Target: target.Summary, Result: result}
	if request.Out == "" {
		response.rawOutput = encoded
	}
	response.traceLines = target.TraceLines()
	return response, nil
}

// PINStatus reports the card PIN retry state.
func (s *InfoService) PINStatus(ctx context.Context, request StatusRequest) (response Response, err error) {
	target, err := s.targets.Resolve(ctx, request.Global)
	if err != nil {
		return Response{}, err
	}
	// attachResolveTrace carries the collected APDU/operation trace on every
	// failure below so diagnostics reach stderr (or the trace file) instead
	// of being dropped with the empty error response.
	defer func() {
		if err != nil {
			err = WithTrace(err, target.TraceLines())
		}
	}()
	defer func() {
		_ = target.Close()
	}()

	status, err := adaptersadmin.ReadPINStatus(target.Runtime, piv.PINTypeCard)
	if err != nil {
		return Response{}, err
	}
	response = Response{
		Command: "pin-status",
		Target:  target.Summary,
		Result:  pinStatusView(status),
	}
	response.traceLines = target.TraceLines()
	return response, nil
}

// PUKStatus reports the PUK retry state when the token supports it.
func (s *InfoService) PUKStatus(ctx context.Context, request StatusRequest) (response Response, err error) {
	target, err := s.targets.Resolve(ctx, request.Global)
	if err != nil {
		return Response{}, err
	}
	// attachResolveTrace carries the collected APDU/operation trace on every
	// failure below so diagnostics reach stderr (or the trace file) instead
	// of being dropped with the empty error response.
	defer func() {
		if err != nil {
			err = WithTrace(err, target.TraceLines())
		}
	}()
	defer func() {
		_ = target.Close()
	}()

	capabilityReport := adapters.ReportCapabilities(target.Runtime.Adapter)
	for _, item := range capabilityReport.Items {
		if item.ID == adapters.CapabilityPUKStatus && item.Support == adapters.CapabilityUnsupported {
			response := Response{
				Command: "puk-status",
				Target:  target.Summary,
				Result:  CredentialStatus{Supported: false, Note: unsupportedCapabilityNote(item.Notes)},
			}
			response.traceLines = target.TraceLines()
			return response, nil
		}
	}
	status, err := adaptersadmin.ReadPINStatus(target.Runtime, piv.PINTypePUK)
	if err != nil {
		return Response{}, err
	}
	response = Response{
		Command: "puk-status",
		Target:  target.Summary,
		Result:  pinStatusView(status),
	}
	response.traceLines = target.TraceLines()
	return response, nil
}

func (s *InfoService) MGMStatus(ctx context.Context, request StatusRequest) (response Response, err error) {
	target, err := s.targets.Resolve(ctx, request.Global)
	if err != nil {
		return Response{}, err
	}
	// attachResolveTrace carries the collected APDU/operation trace on every
	// failure below so diagnostics reach stderr (or the trace file) instead
	// of being dropped with the empty error response.
	defer func() {
		if err != nil {
			err = WithTrace(err, target.TraceLines())
		}
	}()
	defer func() {
		_ = target.Close()
	}()

	capabilityReport := adapters.ReportCapabilities(target.Runtime.Adapter)
	for _, item := range capabilityReport.Items {
		if item.ID == adapters.CapabilityManagementKeyStatus && item.Support == adapters.CapabilityUnsupported {
			response := Response{
				Command: "mgm-status",
				Target:  target.Summary,
				Result:  CredentialStatus{Supported: false, Note: unsupportedCapabilityNote(item.Notes)},
			}
			response.traceLines = target.TraceLines()
			return response, nil
		}
	}
	status, err := adaptersadmin.ReadManagementKeyStatus(target.Runtime)
	if err != nil {
		return Response{}, err
	}
	response = Response{
		Command: "mgm-status",
		Target:  target.Summary,
		Result:  managementKeyStatusView(status),
	}
	response.traceLines = target.TraceLines()
	return response, nil
}

func (s *InfoService) readCredentialStatuses(runtime *adapters.Runtime, capabilityReport adapters.CapabilityReport, warnings *[]Warning) CredentialsView {
	credentials := CredentialsView{}
	if status, err := adaptersadmin.ReadPINStatus(runtime, piv.PINTypeCard); err == nil {
		credentials.PIN = pinStatusView(status)
	} else {
		*warnings = append(*warnings, Warning{Code: "pin-status-failed", Message: err.Error()})
	}

	pukSupported := true
	mgmSupported := true
	for _, item := range capabilityReport.Items {
		switch item.ID {
		case adapters.CapabilityPUKStatus:
			if item.Support == adapters.CapabilityUnsupported {
				pukSupported = false
				credentials.PUK = CredentialStatus{Supported: false, Note: unsupportedCapabilityNote(item.Notes)}
			}
		case adapters.CapabilityManagementKeyStatus:
			if item.Support == adapters.CapabilityUnsupported {
				mgmSupported = false
				credentials.MGM = CredentialStatus{Supported: false, Note: unsupportedCapabilityNote(item.Notes)}
			}
		}
	}

	if pukSupported {
		if status, err := adaptersadmin.ReadPINStatus(runtime, piv.PINTypePUK); err == nil {
			credentials.PUK = pinStatusView(status)
		} else {
			*warnings = append(*warnings, Warning{Code: "puk-status-failed", Message: err.Error()})
		}
	}

	if mgmSupported {
		if status, err := adaptersadmin.ReadManagementKeyStatus(runtime); err == nil {
			credentials.MGM = managementKeyStatusView(status)
		} else {
			*warnings = append(*warnings, Warning{Code: "mgm-status-failed", Message: err.Error()})
		}
	}

	return credentials
}

func pinStatusView(status adapters.PINStatus) CredentialStatus {
	view := credentialStatusView(status.RetriesLeft, status.Blocked, status.DefaultState, status.DefaultReason)
	view.Verified = status.Verified
	return view
}

func managementKeyStatusView(status adapters.ManagementKeyStatus) CredentialStatus {
	view := credentialStatusView(status.RetriesLeft, status.Blocked, status.DefaultState, status.DefaultReason)
	view.Algorithm = status.Algorithm
	return view
}

func credentialStatusView(retries int, blocked bool, state piv.DefaultState, reason piv.DefaultReason) CredentialStatus {
	view := CredentialStatus{Supported: true, RetriesRemaining: retries, Blocked: blocked}
	switch state {
	case piv.DefaultFactory:
		view.DefaultState = "factory"
	case piv.DefaultChanged:
		view.DefaultState = "changed"
	case piv.DefaultUnknown:
		if reason != piv.DefaultReasonNone {
			view.DefaultState = "unknown"
		}
	}
	switch reason {
	case piv.DefaultReasonUnsupported:
		view.DefaultReason = "unsupported"
	case piv.DefaultReasonTagMissing:
		view.DefaultReason = "tag_missing"
	case piv.DefaultReasonMalformed:
		view.DefaultReason = "malformed"
	case piv.DefaultReasonUnreliable:
		view.DefaultReason = "unreliable"
	case piv.DefaultReasonUnverifiable:
		view.DefaultReason = "unverifiable"
	}
	return view
}

func normalizeInfoSections(sections []string) (map[string]bool, error) {
	allowed := map[string]bool{"summary": true, "capabilities": true, "slots": true, "credentials": true}
	if len(sections) == 0 {
		return map[string]bool{"summary": true, "capabilities": true, "slots": true, "credentials": true}, nil
	}
	resolved := make(map[string]bool)
	for _, section := range sections {
		normalized := strings.ToLower(strings.TrimSpace(section))
		if normalized == "" {
			continue
		}
		if !allowed[normalized] {
			return nil, UsageError("unsupported info section", "use summary, capabilities, slots, or credentials")
		}
		resolved[normalized] = true
	}
	return resolved, nil
}

func buildCapabilityViews(report adapters.CapabilityReport, adapter adapters.Adapter) []CapabilityView {
	result := make([]CapabilityView, 0, len(report.Items))
	for _, item := range report.Items {
		if item.ID == adapters.CapabilityGenerateKey && checkKeyGenerationCapability(adapter, piv.PinPolicyDefault, piv.TouchPolicyDefault) != nil {
			item.Support = adapters.CapabilityUnsupported
			item.Notes = "Managed generation requires an adapter that supports the selected token model"
		}
		result = append(result, CapabilityView{ID: string(item.ID), Label: item.Label, Support: string(item.Support), Notes: item.Notes})
	}
	return result
}

func deriveTokenState(runtime *adapters.Runtime, slots []SlotView, report adapters.CapabilityReport) string {
	for _, slot := range slots {
		if slot.KeyPresent || slot.CertPresent || slot.PublicKeySource != "" {
			return "initialized"
		}
	}
	if runtime != nil {
		if _, err := adapters.ReadCHUID(runtime); err == nil {
			return "initialized"
		}
	}
	for _, item := range report.Items {
		if item.ID == adapters.CapabilityInitializeToken && item.Support != adapters.CapabilityUnsupported {
			return "uninitialized"
		}
	}
	return "unknown"
}

func unsupportedCapabilityNote(notes string) string {
	if notes != "" {
		return notes
	}
	return "unsupported on the selected token"
}
