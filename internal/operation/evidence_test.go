package operation

import "testing"

func TestUncertainObservationOnlyVetoesApplied(t *testing.T) {
	success := Frame{Reply: Valid, Status: 0x9000}
	absent := Frame{Reply: Valid, Status: 0x6A82}
	more := Frame{Reply: Valid, Status: 0x6101}
	for _, tc := range []struct {
		name   string
		role   Role
		frames []Frame
		want   Outcome
	}{
		{"opacity in a read", Read, []Frame{{Reply: Uncertain}}, Unknown},
		{"opacity in an authentication", Present, []Frame{success, {Reply: Uncertain}}, Unknown},
		{"opacity in a continuation", Verify, []Frame{more, {Continuation: true, Reply: Uncertain}}, Unknown},
		{"qualified read continuation", Read, []Frame{more, {Continuation: true, Reply: Valid, Status: 0x9000}}, Applied},
		{"qualified authentication in a shared command", Present, []Frame{success, success}, Applied},
		{"attested optional absence", Read, []Frame{absent}, Applied},
		{"optional read rejected by transport before transmission", Read, []Frame{{Reply: Unsent}}, Applied},
		{"opacity in selection", Select, []Frame{{Reply: Uncertain}}, Applied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			observation := NewCommand(Step{Role: tc.role})
			for _, frame := range tc.frames {
				observation.Record(frame)
			}

			refused := New("refused")
			refused.Observe(observation)
			if result := refused.Result(); result.Outcome != NotSent {
				t.Fatalf("before write, outcome = %v, want NotSent", result.Outcome)
			}
			refused.QualifyRefusal(func(e CommandEvidence) bool { return e.Status == absent.Status })
			target := NewCommand(Step{Role: Target})
			target.Record(absent)
			refused.Observe(target)
			if result := refused.Result(); result.Outcome != Refused {
				t.Fatalf("after a qualified refusal, outcome = %v, want Refused", result.Outcome)
			}

			completed := New("completed")
			completed.Observe(observation)
			target = NewCommand(Step{Role: Target})
			target.Record(success)
			completed.Observe(target)
			completed.Confirm()
			if result := completed.Result(); result.Outcome != tc.want {
				t.Fatalf("after confirmation, outcome = %v, want %v", result.Outcome, tc.want)
			}
		})
	}
}
