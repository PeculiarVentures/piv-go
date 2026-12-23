package sim

import (
	"errors"
	"slices"
	"sync"
)

// Status identifies a virtual reader and the ATR of the inserted card.
type Status struct {
	ReaderName string
	ReaderID   string
	ATR        []byte
}

// Host holds a set of virtual readers over open devices.
type Host struct {
	mu       sync.Mutex
	devices  map[string]*Device
	readers  []string
	closed   bool
	closeErr error
}

// NewHost takes ownership of its devices after checking reader uniqueness.
func NewHost(devices ...*Device) (*Host, error) {
	h := &Host{devices: make(map[string]*Device, len(devices))}
	ids := make(map[string]struct{}, len(devices))
	for _, d := range devices {
		if d == nil {
			return nil, ErrReaderNotFound
		}
		status, err := d.status()
		if err != nil {
			return nil, err
		}
		_, duplicateID := ids[status.ReaderID]
		if duplicateID || h.devices[status.ReaderName] != nil {
			return nil, ErrDuplicateReader
		}
		h.devices[status.ReaderName] = d
		ids[status.ReaderID] = struct{}{}
		h.readers = append(h.readers, status.ReaderName)
	}
	slices.Sort(h.readers)
	return h, nil
}

// ListReaders returns a sorted copy of the virtual reader names.
func (h *Host) ListReaders() ([]string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return nil, ErrClosed
	}
	return slices.Clone(h.readers), nil
}

// Connect opens a connection to the named virtual reader.
func (h *Host) Connect(reader string) (*Conn, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	d, err := h.device(reader)
	if err != nil {
		return nil, err
	}
	return d.Connect()
}

// Status polls the reader without opening a connection or new lease.
func (h *Host) Status(reader string) (Status, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	d, err := h.device(reader)
	if err != nil {
		return Status{}, err
	}
	return d.status()
}

func (h *Host) device(reader string) (*Device, error) {
	if h.closed {
		return nil, ErrClosed
	}
	d := h.devices[reader]
	if d == nil {
		return nil, ErrReaderNotFound
	}
	return d, nil
}

func (d *Device) status() (Status, error) {
	d.lock()
	defer d.unlock()
	if d.stopped != nil {
		return Status{}, d.stopped
	}
	return Status{
		ReaderName: d.readerName, ReaderID: d.snapshot.Identity.ReaderID,
		ATR: slices.Clone(d.snapshot.Profile.ATR),
	}, nil
}

// Close releases all devices and prevents new activity through the host.
func (h *Host) Close() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.closed {
		h.closed = true
		var failures []error
		for _, reader := range h.readers {
			failures = append(failures, h.devices[reader].Close())
		}
		h.closeErr = errors.Join(failures...)
	}
	return h.closeErr
}
