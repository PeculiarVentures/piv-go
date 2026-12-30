package sim

import (
	"time"

	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/driver"
)

// TouchRequest identifies the slot or management key requesting user presence.
type TouchRequest struct {
	Reference byte
	Policy    byte
}

// WithTouchHandler supplies user presence when a virtual operation requests it.
// The handler runs while the device is locked and must not call Device methods.
// A nil handler leaves touches under the control of Device.Touch.
func WithTouchHandler(handler func(TouchRequest) bool) Option {
	return func(opts *options) { opts.touchHandler = handler }
}

// WithClock supplies the clock used to expire cached user presence.
// The default clock is time.Now. A nil clock also selects the default.
func WithClock(clock func() time.Time) Option {
	return func(opts *options) {
		opts.clock = clock
		if clock == nil {
			opts.clock = time.Now
		}
	}
}

// Touch queues at most one user-presence event for the next operation that requests it.
// The event is volatile and is cleared by reinsertion, restore or close.
func (d *Device) Touch() error {
	d.lock()
	defer d.unlock()
	if d.stopped != nil {
		return d.stopped
	}
	d.touch.queued = true
	return nil
}

type touchState struct {
	clock     func() time.Time
	handler   func(TouchRequest) bool
	queued    bool
	touched   bool
	lastTouch time.Time
}

func (t *touchState) configure(opts options) {
	t.clock, t.handler = opts.clock, opts.touchHandler
}

func (t *touchState) clear() {
	t.queued = false
	t.touched = false
	t.lastTouch = time.Time{}
}

func (t *touchState) authorize(request driver.TouchRequest) bool {
	now := time.Now()
	if t.clock != nil {
		now = t.clock()
	}
	if request.CacheFor > 0 && t.touched && !now.After(t.lastTouch.Add(request.CacheFor)) {
		return true
	}
	accepted := t.queued
	if accepted {
		t.queued = false
	} else if t.handler != nil {
		accepted = t.handler(TouchRequest{Reference: request.Reference, Policy: request.Policy})
	}
	if accepted {
		now = time.Now()
		if t.clock != nil {
			now = t.clock()
		}
		t.touched = true
		t.lastTouch = now
	}
	return accepted
}
