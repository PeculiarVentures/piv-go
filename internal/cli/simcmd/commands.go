// Package simcmd contains virtual card management commands with no PC/SC dependencies.
package simcmd

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

// ErrSpecFile identifies a failure to read the file passed to create --from.
var ErrSpecFile = errors.New("unable to read virtual card specification")

// NewCommand creates the piv sim command and its local store operations.
func NewCommand() *cobra.Command {
	command := &cobra.Command{Use: "sim", Short: "Manage offline virtual PIV cards"}
	models := &cobra.Command{
		Use: "models", Short: "List virtual card models and behavior sources", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			models := sim.Models()
			return output(cmd, struct {
				Models []sim.ModelInfo `json:"models"`
			}{models}, func(out io.Writer) error {
				for _, model := range models {
					if _, err := fmt.Fprintf(out, "%s\t%s\n", model.ID, model.ReaderName); err != nil {
						return err
					}
					for _, source := range model.Sources {
						if _, err := fmt.Fprintf(out, "  %s\t%s (%s)\n", source.Kind, source.Behavior, source.Ref); err != nil {
							return err
						}
					}
				}
				return nil
			})
		},
	}
	var modelID, specFile, attestationAlgorithm string
	var prompt bool
	create := storeCommand("create", "Create a virtual card with synthetic credentials", true, func(cmd *cobra.Command, dir *store.Dir, id string) (err error) {
		spec := sim.Spec{Model: modelID}
		if cmd.Flags().Changed("from") {
			if err := readSpec(specFile, &spec); err != nil {
				return err
			}
		}
		if cmd.Flags().Changed("attestation-algorithm") {
			algorithm, err := sim.ParseAttestationAlgorithm(attestationAlgorithm)
			if err != nil {
				return err
			}
			spec.AttestationAlgorithm = algorithm
		}
		var creds *sim.Credentials
		if model, ok := sim.LookupModel(spec.Model); prompt && ok {
			creds, err = readCredentials(cmd, model)
			if err != nil {
				return err
			}
		}
		device, err := sim.Create(cmd.Context(), dir, id, spec, creds)
		if err != nil {
			return err
		}
		defer func() { err = errors.Join(err, device.Close()) }()
		return showDevice(cmd, device)
	})
	create.Flags().StringVar(&modelID, "model", "", "Model ID from piv sim models")
	create.Flags().StringVar(&specFile, "from", "", "Read a virtual card specification from a local JSON file")
	create.Flags().StringVar(&attestationAlgorithm, "attestation-algorithm", "", "Override the synthetic attestation CA algorithm: rsa2048, p256, p384, or mldsa87")
	create.Flags().BoolVar(&prompt, "prompt", false, "Read synthetic credentials from stdin in place of factory defaults")
	create.MarkFlagsOneRequired("model", "from")
	create.MarkFlagsMutuallyExclusive("model", "from")

	list := storeCommand("list", "List saved virtual cards", false, func(cmd *cobra.Command, dir *store.Dir, _ string) error {
		ids, err := dir.List(cmd.Context())
		if err != nil {
			return err
		}
		return output(cmd, ids, func(out io.Writer) error {
			for _, id := range ids {
				if _, err := fmt.Fprintln(out, id); err != nil {
					return err
				}
			}
			return nil
		})
	})
	inspect := storeCommand("inspect", "Inspect the identity, revision and retry counts", true, func(cmd *cobra.Command, dir *store.Dir, id string) (err error) {
		device, err := sim.Open(cmd.Context(), dir, id)
		if err != nil {
			return err
		}
		defer func() { err = errors.Join(err, device.Close()) }()
		return showDevice(cmd, device)
	})
	var restoreID string
	restore := storeCommand("restore", "Restore the card's initial state", true, func(cmd *cobra.Command, dir *store.Dir, id string) (err error) {
		device, err := sim.Open(cmd.Context(), dir, id)
		if err != nil {
			return err
		}
		defer func() { err = errors.Join(err, device.Close()) }()
		if err := confirmCard(cmd, id, restoreID); err != nil {
			return err
		}
		if err := device.RestoreInitial(); err != nil {
			return err
		}
		return showDevice(cmd, device)
	})
	restore.Flags().StringVar(&restoreID, "confirm-id", "", "Confirm the exact virtual card ID")
	var deleteID string
	remove := storeCommand("delete", "Delete a saved virtual card", true, func(cmd *cobra.Command, dir *store.Dir, id string) error {
		if err := confirmCard(cmd, id, deleteID); err != nil {
			return err
		}
		publication, err := dir.Delete(cmd.Context(), id)
		if err != nil {
			return err
		}
		warnDurability(cmd, publication.DurabilityDegraded)
		return output(cmd, struct {
			ID                 string `json:"id"`
			Deleted            bool   `json:"deleted"`
			DurabilityDegraded bool   `json:"durabilityDegraded,omitempty"`
		}{id, true, publication.DurabilityDegraded}, func(out io.Writer) error {
			_, err := fmt.Fprintf(out, "Deleted virtual card %s\n", id)
			return err
		})
	})
	remove.Flags().StringVar(&deleteID, "confirm-id", "", "Confirm the exact virtual card ID")
	command.AddCommand(models, create, list, inspect, restore, remove)
	return command
}

func storeCommand(use, short string, requireID bool, run func(*cobra.Command, *store.Dir, string) error) *cobra.Command {
	var root, id string
	cmd := &cobra.Command{
		Use: use, Short: short, Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) (err error) {
			if strings.TrimSpace(root) == "" || (requireID && id == "") {
				return errors.New("store directory and required card ID must be non-empty")
			}
			dir, err := store.OpenDir(root)
			if err != nil {
				return err
			}
			defer func() { err = errors.Join(err, dir.Close()) }()
			return run(cmd, dir, id)
		},
	}
	cmd.Flags().StringVar(&root, "store", "", "Private simulator store directory")
	_ = cmd.MarkFlagRequired("store")
	if requireID {
		cmd.Flags().StringVar(&id, "id", "", "Virtual card ID")
		_ = cmd.MarkFlagRequired("id")
	}
	return cmd
}

func output(cmd *cobra.Command, data any, render func(io.Writer) error) error {
	if enabled, _ := cmd.Flags().GetBool("json"); enabled {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(data)
	}
	return render(cmd.OutOrStdout())
}

func showDevice(cmd *cobra.Command, device *sim.Device) error {
	info := device.Info()
	warnDurability(cmd, info.DurabilityDegraded)
	return output(cmd, info, func(out io.Writer) error {
		if _, err := fmt.Fprintf(out, "Emulator: %s (%s)\nReader: %s\nSerial: %d\nRevision: %d\n", info.ID, info.Model, info.ReaderName, info.Serial, info.Revision); err != nil {
			return err
		}
		for _, name := range []string{"pin", "puk", "mgm"} {
			counter, ok := info.Counters[name]
			if !ok {
				continue
			}
			var value any = counter.Kind
			if counter.Kind == "known" {
				value = fmt.Sprintf("%d/%d", counter.Left, counter.Limit)
			}
			if _, err := fmt.Fprintf(out, "%s attempts: %s\n", strings.ToUpper(name), value); err != nil {
				return err
			}
		}
		return nil
	})
}

func warnDurability(cmd *cobra.Command, degraded bool) {
	if degraded {
		_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "Warning: virtual card was updated, but directory synchronization failed")
	}
}

func readSpec(path string, spec *sim.Spec) error {
	file, err := os.Open(path)
	if err != nil {
		return errors.Join(ErrSpecFile, err)
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, store.MaxStateBytes+1))
	if err != nil {
		return errors.Join(ErrSpecFile, err)
	}
	if len(data) > store.MaxStateBytes {
		return fmt.Errorf("virtual card specification exceeds %d bytes", store.MaxStateBytes)
	}
	if err := json.Unmarshal(data, spec); err != nil {
		var syntax *json.SyntaxError
		if errors.As(err, &syntax) {
			return fmt.Errorf("invalid virtual card specification JSON at byte %d", syntax.Offset)
		}
		return err
	}
	return nil
}

func readCredentials(cmd *cobra.Command, model sim.ModelInfo) (*sim.Credentials, error) {
	input := cmd.InOrStdin()
	reader := bufio.NewReaderSize(input, 128)
	var tty *os.File
	if file, ok := input.(*os.File); ok && term.IsTerminal(int(file.Fd())) {
		tty = file
	}
	if nonInteractive, _ := cmd.Flags().GetBool("non-interactive"); nonInteractive && tty != nil {
		return nil, errors.New("redirect synthetic credentials to stdin or omit --prompt to use factory credentials")
	}
	read := func(label string) (string, error) {
		if tty == nil {
			return readLine(reader)
		}
		value, err := readPassword(cmd, tty, "Enter synthetic "+label+": ")
		if err != nil {
			return "", err
		}
		confirmation, err := readPassword(cmd, tty, "Confirm synthetic "+label+": ")
		if err != nil {
			return "", err
		}
		if value != confirmation {
			return "", errors.New("synthetic credential confirmation did not match")
		}
		return value, nil
	}
	pin, err := read("PIN")
	if err != nil {
		return nil, err
	}
	var puk string
	if model.HasPUK {
		puk, err = read("PUK")
		if err != nil {
			return nil, err
		}
	}
	var mgm []byte
	if model.ManagementKeyBytes > 0 {
		value, err := read("management key (hex)")
		if err != nil {
			return nil, err
		}
		mgm, err = hex.DecodeString(value)
		if err != nil || len(mgm) != model.ManagementKeyBytes {
			return nil, fmt.Errorf("synthetic management key must be %d bytes in hexadecimal", model.ManagementKeyBytes)
		}
	}
	return sim.NewCredentials(pin, puk, mgm), nil
}

func readPassword(cmd *cobra.Command, tty *os.File, prompt string) (string, error) {
	_, _ = fmt.Fprint(cmd.ErrOrStderr(), prompt)
	value, err := term.ReadPassword(int(tty.Fd()))
	_, _ = fmt.Fprintln(cmd.ErrOrStderr())
	return string(value), err
}

func readLine(reader *bufio.Reader) (string, error) {
	line, err := reader.ReadSlice('\n')
	if (err != nil && err != io.EOF) || len(line) == 0 {
		return "", errors.New("required input is missing or too long")
	}
	return strings.TrimSuffix(strings.TrimSuffix(string(line), "\n"), "\r"), nil
}

func confirmCard(cmd *cobra.Command, id, confirmation string) error {
	if confirmation == "" {
		if nonInteractive, _ := cmd.Flags().GetBool("non-interactive"); nonInteractive {
			return errors.New("--confirm-id is required in non-interactive mode")
		}
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Type the virtual card ID %s to confirm: ", id)
		var err error
		confirmation, err = readLine(bufio.NewReaderSize(cmd.InOrStdin(), 128))
		if err != nil {
			return err
		}
	}
	if confirmation != id {
		return errors.New("virtual card ID confirmation did not match")
	}
	return nil
}
