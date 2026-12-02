package app

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

func TestResolveStringTrimsEnvironmentLineEnding(t *testing.T) {
	const env = "PIV_TEST_CREDENTIAL"
	for _, tc := range []struct {
		name  string
		value string
		want  string
	}{
		{name: "LF with spaces", value: " Ab1!x \n", want: " Ab1!x "},
		{name: "CRLF with spaces", value: " Ab1!x \r\n", want: " Ab1!x "},
		{name: "CR with spaces", value: " Ab1!x \r", want: " Ab1!x "},
		{name: "only LF", value: "\n", want: "fallback"},
		{name: "only CRLF", value: "\r\n", want: "fallback"},
		{name: "only CR", value: "\r", want: "fallback"},
		{name: "only spaces", value: "   ", want: "   "},
		{name: "one line ending", value: "Ab1!x\n\r\n", want: "Ab1!x\n"},
		{name: "unpaired CR", value: "Ab1!x\r", want: "Ab1!x"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(env, tc.value)
			resolver := NewCredentialResolver(strings.NewReader("fallback\n"), io.Discard, false)
			value, err := resolver.ResolveString(SecretRequest{Label: "PIN", EnvVar: env, ReadFromStdin: true})
			if err != nil || value != tc.want {
				t.Fatalf("ResolveString returned %q, %v, want %q", value, err, tc.want)
			}
		})
	}
}

func TestResolveStringPreservesCredentialWhitespace(t *testing.T) {
	for _, source := range []struct {
		name        string
		stdin       bool
		interactive bool
	}{
		{name: "stdin", stdin: true},
		{name: "prompt", interactive: true},
	} {
		t.Run(source.name, func(t *testing.T) {
			resolver := NewCredentialResolver(strings.NewReader("      \r\n Ab1!x \nfinal\r"), io.Discard, source.interactive)
			for _, want := range []string{"      ", " Ab1!x ", "final"} {
				value, err := resolver.ResolveString(SecretRequest{Label: "PIN", ReadFromStdin: source.stdin})
				if err != nil || value != want {
					t.Fatalf("ResolveString returned %q, %v; want %q", value, err, want)
				}
			}
		})
	}
}

func TestResolveManagementKeyFallsBackFromBlankEnvironment(t *testing.T) {
	const env = "PIV_TEST_MANAGEMENT_KEY"
	t.Setenv(env, " \t ")
	resolver := NewCredentialResolver(strings.NewReader(" 0102030405060708090a0b0c0d0e0f10 \r\n"), io.Discard, false)
	key, err := resolver.ResolveManagementKey(SecretRequest{Label: "management key", EnvVar: env, ReadFromStdin: true})
	want := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	if err != nil || !bytes.Equal(key, want) {
		t.Fatalf("ResolveManagementKey returned %x, %v; want %x", key, err, want)
	}
}
