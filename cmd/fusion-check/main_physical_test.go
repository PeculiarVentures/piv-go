package main

import (
	"errors"
	"testing"
)

func TestPersistentStopMarker(t *testing.T) {
	configDir := t.TempDir()
	serial := []byte{0xAB, 0x12, 0x3F}
	type attempt struct {
		marker *stopMarker
		err    error
	}
	ready := make(chan struct{})
	results := make(chan attempt, 2)
	for i := 0; i < 2; i++ {
		go func() {
			<-ready
			marker, err := acquireStopMarker(configDir, serial)
			results <- attempt{marker, err}
		}()
	}
	close(ready)
	var previous *stopMarker
	for i := 0; i < 2; i++ {
		result := <-results
		if result.err == nil && previous == nil {
			previous = result.marker
		} else if !errors.Is(result.err, errPreviouslyStopped) {
			t.Fatalf("concurrent marker result %+v", result)
		}
	}
	if previous == nil {
		t.Fatal("no caller reserved the marker")
	}
	if _, err := acquireStopMarker(configDir, serial); !errors.Is(err, errPreviouslyStopped) {
		t.Fatalf("fresh lookup did not detect the existing reservation: %v", err)
	}
	other, err := acquireStopMarker(configDir, []byte{1})
	if err != nil {
		t.Fatalf("different serial blocked: %v", err)
	}
	if err := other.release(); err != nil {
		t.Fatal(err)
	}
	if err := previous.release(); err != nil {
		t.Fatal(err)
	}
	fresh, err := acquireStopMarker(configDir, serial)
	if err != nil {
		t.Fatalf("clean release did not permit a fresh reservation: %v", err)
	}
	if err := fresh.release(); err != nil {
		t.Fatal(err)
	}
}
