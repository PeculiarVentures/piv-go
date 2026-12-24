package adapters

import (
	"errors"
	"fmt"

	"github.com/PeculiarVentures/piv-go/internal/credential"
	"github.com/PeculiarVentures/piv-go/piv"
)

// APDULogProvider exposes collected APDU trace lines for an execution source.
type APDULogProvider interface {
	APDULog() []string
}

// Session carries the runtime context for adapter capability calls.
//
// It keeps the explicit execution state for one token interaction chain. It is
// not a generic value bag like context.Context. Callers should prefer
// constructing sessions via NewSession and deriving adjusted copies via Clone.
type Session struct {
	Client              *piv.Client
	APDULogSource       APDULogProvider
	Observer            Observer
	ReaderName          string
	ManagementAlgorithm byte
	ManagementKey       []byte
}

// SessionOption applies one explicit session configuration change.
type SessionOption func(session *Session)

// NewSession creates one execution session for the provided client.
func NewSession(client *piv.Client, options ...SessionOption) *Session {
	session := &Session{Client: client}
	applySessionOptions(session, options...)
	return session
}

// Clone creates a copy of the session and applies additional options.
func (s *Session) Clone(options ...SessionOption) *Session {
	if s == nil {
		return nil
	}
	clone := &Session{
		Client:              s.Client,
		APDULogSource:       s.APDULogSource,
		Observer:            s.Observer,
		ReaderName:          s.ReaderName,
		ManagementAlgorithm: s.ManagementAlgorithm,
		ManagementKey:       append([]byte(nil), s.ManagementKey...),
	}
	applySessionOptions(clone, options...)
	return clone
}

// WithReaderName sets the reader identity for a session.
func WithReaderName(readerName string) SessionOption {
	return func(session *Session) {
		session.ReaderName = readerName
	}
}

// WithManagementCredentials sets the management key algorithm and key material.
func WithManagementCredentials(algorithm byte, key []byte) SessionOption {
	return func(session *Session) {
		session.ManagementAlgorithm = algorithm
		session.ManagementKey = append([]byte(nil), key...)
	}
}

// WithObserver sets the adapter-level event observer.
func WithObserver(observer Observer) SessionOption {
	return func(session *Session) {
		session.Observer = observer
	}
}

// WithAPDULogSource sets the APDU log source for a session.
func WithAPDULogSource(source APDULogProvider) SessionOption {
	return func(session *Session) {
		session.APDULogSource = source
	}
}

// WithTraceCollector attaches one collector as both the observer and APDU source.
func WithTraceCollector(collector *TraceCollector) SessionOption {
	return func(session *Session) {
		session.Observer = collector
		session.APDULogSource = collector
	}
}

// Runtime binds a session to the adapter chosen for its reader.
type Runtime struct {
	Session *Session
	Adapter Adapter
}

// RSACommandChainingAdapter reports readers whose cards need every RSA private
// operation sent as short chained commands instead of one extended APDU.
// The check must use session details only and perform no card I/O.
type RSACommandChainingAdapter interface {
	RequiresRSACommandChaining(session *Session) bool
}

// NewRuntime creates a runtime from an already prepared session and adapter.
// If the adapter requires RSA command chaining for this session, NewRuntime
// replaces session.Client with a client for the same connection that uses it.
// Take the client from the session after this call.
func NewRuntime(session *Session, adapter Adapter) *Runtime {
	if chaining, ok := adapter.(RSACommandChainingAdapter); ok && session != nil && chaining.RequiresRSACommandChaining(session) {
		session.Client = session.Client.WithRSACommandChaining()
	}
	return &Runtime{Session: session, Adapter: adapter}
}

// ValidateManagementCredentials checks the session's current key before I/O.
// An ambiguous 24-byte key can be resolved later from card metadata.
func (s *Session) ValidateManagementCredentials() error {
	if len(s.ManagementKey) == 0 {
		return fmt.Errorf("adapters: management key is required")
	}
	algorithm := s.ManagementAlgorithm
	if algorithm == 0 {
		if len(s.ManagementKey) == 24 {
			return nil
		}
		var err error
		algorithm, err = ResolveManagementKeyAlgorithm(nil, nil, s.ManagementKey)
		if err != nil {
			return err
		}
	}
	return piv.ValidateManagementKey(algorithm, s.ManagementKey)
}

// AuthenticateManagementKey authenticates the session's configured management
// credentials using the supplied adapter for algorithm resolution and
// classification of a direct rejection when supported.
func (s *Session) AuthenticateManagementKey(adapter Adapter) error {
	if err := requireSessionClient(s); err != nil {
		return err
	}
	if len(s.ManagementKey) == 0 {
		return fmt.Errorf("adapters: management key is required")
	}
	if s.ManagementAlgorithm == 0 {
		s.Observe(LogLevelDebug, adapter, "authenticate-management-key", "resolving management key algorithm from key material")
		algorithm, err := ResolveManagementKeyAlgorithm(s, adapter, s.ManagementKey)
		if err != nil {
			return err
		}
		s.ManagementAlgorithm = algorithm
		s.Observe(LogLevelDebug, adapter, "authenticate-management-key", "resolved management key algorithm 0x%02X", algorithm)
	}
	s.Observe(LogLevelInfo, adapter, "authenticate-management-key", "authenticating management key")
	err := s.Client.AuthenticateManagementKeyWithAlgorithm(s.ManagementAlgorithm, s.ManagementKey)
	sw, direct := credential.ManagementResponseStatus(err)
	classifier, supported := adapter.(ManagementKeyRejectionAdapter)
	if direct && supported {
		result := classifier.ClassifyManagementKeyRejection(sw, piv.CredentialStepVerify, err)
		if rejection, ok := result.(*piv.CredentialRejectedError); ok && rejection != nil &&
			rejection.Kind == piv.CredentialManagementKey && rejection.Step == piv.CredentialStepVerify &&
			errors.Is(rejection, err) {
			return rejection
		}
	}
	return err
}

// AuthenticateManagementKey authenticates the runtime session with its bound adapter.
func (r *Runtime) AuthenticateManagementKey() error {
	if r == nil || r.Session == nil {
		return fmt.Errorf("adapters: session is required")
	}
	return r.Session.AuthenticateManagementKey(r.Adapter)
}

func applySessionOptions(session *Session, options ...SessionOption) {
	for _, option := range options {
		if option != nil {
			option(session)
		}
	}
}
