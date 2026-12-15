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

	"github.com/PeculiarVentures/piv-go/emulator/catalog"
	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

// NewCommand creates the piv sim command and its local store operations.
func NewCommand() *cobra.Command {
	command := &cobra.Command{Use: "sim", Short: "Manage offline virtual PIV cards"}
	profiles := &cobra.Command{
		Use: "profiles", Short: "List virtual card profiles and images", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cat := catalog.Builtin()
			images := cat.Images()
			return output(cmd, struct {
				Profiles []catalog.ProfileInfo `json:"profiles"`
				Images   []catalog.ImageInfo   `json:"images"`
			}{cat.Profiles(), images}, func(out io.Writer) error {
				for _, image := range images {
					if _, err := fmt.Fprintf(out, "%s\t%s\n", image.ID, image.ProfileID); err != nil {
						return err
					}
				}
				return nil
			})
		},
	}
	var imageID string
	var factory bool
	create := storeCommand("create", "Create a virtual card with synthetic credentials", true, func(cmd *cobra.Command, dir *store.Dir, id string) (err error) {
		cat := catalog.Builtin()
		image, err := cat.Image(imageID)
		if err != nil {
			return err
		}
		var creds *sim.Credentials
		if factory {
			creds, err = sim.FactoryCredentials(image)
		} else {
			profile, ok := cat.Profile(image.ProfileID)
			if !ok {
				return errors.New("virtual card image has no profile")
			}
			creds, err = readCredentials(cmd, profile)
		}
		if err != nil {
			return err
		}
		device, err := sim.Create(cmd.Context(), dir, id, image, creds)
		if err != nil {
			return err
		}
		defer func() { err = errors.Join(err, device.Close()) }()
		return showDevice(cmd, device)
	})
	create.Flags().StringVar(&imageID, "image", "", "Initial image from piv sim profiles")
	create.Flags().BoolVar(&factory, "factory", false, "Use the profile's synthetic factory credentials")
	_ = create.MarkFlagRequired("image")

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
	restore := storeCommand("restore", "Restore the card's initial image", true, func(cmd *cobra.Command, dir *store.Dir, id string) (err error) {
		device, err := sim.Open(cmd.Context(), dir, id)
		if err != nil {
			return err
		}
		defer func() { err = errors.Join(err, device.Close()) }()
		if err := confirmCard(cmd, id, restoreID); err != nil {
			return err
		}
		if err := device.RestoreImage(); err != nil {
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
	command.AddCommand(profiles, create, list, inspect, restore, remove)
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
		if _, err := fmt.Fprintf(out, "Emulator: %s (%s)\nImage: %s\nReader: %s\nSerial: %d\nRevision: %d\n", info.ID, info.ProfileID, info.ImageID, info.ReaderName, info.Serial, info.Revision); err != nil {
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

func readCredentials(cmd *cobra.Command, profile catalog.ProfileInfo) (*sim.Credentials, error) {
	input := cmd.InOrStdin()
	reader := bufio.NewReaderSize(input, 128)
	var tty *os.File
	if file, ok := input.(*os.File); ok && term.IsTerminal(int(file.Fd())) {
		tty = file
	}
	if nonInteractive, _ := cmd.Flags().GetBool("non-interactive"); nonInteractive && tty != nil {
		return nil, errors.New("redirect synthetic credentials to stdin or use --factory")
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
	if profile.HasPUK {
		puk, err = read("PUK")
		if err != nil {
			return nil, err
		}
	}
	var mgm []byte
	if profile.ManagementKeyBytes > 0 {
		value, err := read("management key (hex)")
		if err != nil {
			return nil, err
		}
		mgm, err = hex.DecodeString(value)
		if err != nil || len(mgm) != profile.ManagementKeyBytes {
			return nil, fmt.Errorf("synthetic management key must be %d bytes in hexadecimal", profile.ManagementKeyBytes)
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
