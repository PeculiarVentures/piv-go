package main

import (
	"context"

	"github.com/PeculiarVentures/piv-go/internal/cli/app"
	"github.com/spf13/cobra"
)

func (c *cli) newCertCommand() *cobra.Command {
	command := &cobra.Command{Use: "cert", Short: "Manage slot certificates"}

	var exportFormat string
	var exportOut string
	export := &cobra.Command{
		Use:   "export <slot>",
		Short: "Export a slot certificate",
		Long:  "Export a slot certificate. On SafeNet Fusion, slots 82 through 95 support certificate export.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return c.execute(cmd, func(ctx context.Context, global app.GlobalOptions) (app.Response, error) {
				slot, err := app.ParseSlotIncludingRetired(args[0])
				if err != nil {
					return app.Response{}, err
				}
				return c.info.CertExport(ctx, app.ExportRequest{Global: global, Slot: slot, Format: exportFormat, Out: exportOut})
			})
		},
	}
	export.Flags().StringVar(&exportFormat, "format", "", "Export format: pem or der")
	export.Flags().StringVarP(&exportOut, "out", "o", "", "Write the certificate to a file")

	var importRawCert bool
	var trustInstalledCertificateKey bool
	var importMGMStdin bool
	var importMGMEnv string
	importCommand := &cobra.Command{
		Use:   "import <slot> <path>",
		Short: "Import a certificate into a slot",
		Long:  "Import a certificate that matches the slot key. On SafeNet Fusion, retired slots 82 through 95 support certificate import.",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return c.execute(cmd, func(ctx context.Context, global app.GlobalOptions) (app.Response, error) {
				slot, err := app.ParseSlotForCertificateChange(args[0])
				if err != nil {
					return app.Response{}, err
				}
				return c.mutations.CertImport(ctx, app.CertImportRequest{
					Global: global, Slot: slot, Path: args[1], Raw: importRawCert,
					TrustInstalledCertificateKey: trustInstalledCertificateKey,
					ManagementKey:                c.secretRequest("management key", "Enter management key: ", importMGMEnv, "PIV_MANAGEMENT_KEY", importMGMStdin),
				})
			})
		},
	}
	importCommand.Flags().BoolVar(&importRawCert, "raw-cert", false, "Compatibility flag. All imports validate the certificate against the slot key")
	importCommand.Flags().BoolVar(&trustInstalledCertificateKey, "trust-installed-cert-key", false, "Use the installed YubiKey certificate's key if metadata and templates supply no key")
	importCommand.Flags().BoolVar(&importMGMStdin, "mgm-stdin", false, "Read the management key from stdin")
	importCommand.Flags().StringVar(&importMGMEnv, "mgm-env", "", "Read the management key from the specified environment variable")

	deleteYes := false
	deleteDryRun := false
	var deleteMGMStdin bool
	var deleteMGMEnv string
	deleteCommand := &cobra.Command{
		Use:   "delete <slot>",
		Short: "Delete a slot certificate",
		Long:  "Delete a slot certificate. On SafeNet Fusion, retired slots 82 through 95 support certificate deletion.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return c.execute(cmd, func(ctx context.Context, global app.GlobalOptions) (app.Response, error) {
				slot, err := app.ParseSlotForCertificateChange(args[0])
				if err != nil {
					return app.Response{}, err
				}
				return c.mutations.CertDelete(ctx, app.DeleteRequest{Global: global, Slot: slot, Yes: deleteYes, DryRun: deleteDryRun, ManagementKey: c.secretRequest("management key", "Enter management key: ", deleteMGMEnv, "PIV_MANAGEMENT_KEY", deleteMGMStdin)})
			})
		},
	}
	deleteCommand.Flags().BoolVarP(&deleteYes, "yes", "y", false, "Skip the destructive-operation confirmation")
	deleteCommand.Flags().BoolVar(&deleteDryRun, "dry-run", false, "Show the planned action without mutating the token")
	deleteCommand.Flags().BoolVar(&deleteMGMStdin, "mgm-stdin", false, "Read the management key from stdin")
	deleteCommand.Flags().StringVar(&deleteMGMEnv, "mgm-env", "", "Read the management key from the specified environment variable")

	command.AddCommand(export, importCommand, deleteCommand)
	return command
}

func (c *cli) newKeyCommand() *cobra.Command {
	command := &cobra.Command{Use: "key", Short: "Manage slot keys and key operations"}

	var generateAlgorithm string
	var generateMGMStdin bool
	var generateMGMEnv string
	var generatePinPolicy string
	var generateTouchPolicy string
	var generateDryRun bool
	generate := &cobra.Command{
		Use:   "generate <slot>",
		Short: "Generate a new key in a slot",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return c.execute(cmd, func(ctx context.Context, global app.GlobalOptions) (app.Response, error) {
				slot, err := app.ParseSlotForMutation(args[0])
				if err != nil {
					return app.Response{}, err
				}
				algorithm, algorithmName, err := app.ParseKeyAlgorithm(generateAlgorithm)
				if err != nil {
					return app.Response{}, err
				}
				pinPolicy, err := app.ParsePINPolicy(generatePinPolicy)
				if err != nil {
					return app.Response{}, err
				}
				touchPolicy, err := app.ParseTouchPolicy(generateTouchPolicy)
				if err != nil {
					return app.Response{}, err
				}
				return c.mutations.KeyGenerate(ctx, app.KeyGenerateRequest{
					Global:        global,
					Slot:          slot,
					Algorithm:     algorithm,
					AlgorithmName: algorithmName,
					PinPolicy:     pinPolicy,
					TouchPolicy:   touchPolicy,
					ManagementKey: c.secretRequest("management key", "Enter management key: ", generateMGMEnv, "PIV_MANAGEMENT_KEY", generateMGMStdin),
					DryRun:        generateDryRun,
				})
			})
		},
	}
	generate.Flags().StringVar(&generateAlgorithm, "alg", "", "Key algorithm: p256, p384, rsa1024, rsa2048, rsa3072, rsa4096, ed25519, x25519, mldsa44, mldsa65, mldsa87, mlkem512, mlkem768, mlkem1024 (preview)")
	_ = generate.MarkFlagRequired("alg")
	generate.Flags().BoolVar(&generateMGMStdin, "mgm-stdin", false, "Read the management key from stdin")
	generate.Flags().StringVar(&generateMGMEnv, "mgm-env", "", "Read the management key from the specified environment variable")
	generate.Flags().StringVar(&generatePinPolicy, "pin-policy", "", "Slot PIN policy: never, once, or always (default omits the tag; the device applies its own default)")
	generate.Flags().StringVar(&generateTouchPolicy, "touch-policy", "", "Slot touch policy: never, always, or cached (default omits the tag; the device applies its own default)")
	generate.Flags().BoolVar(&generateDryRun, "dry-run", false, "Show the planned action without mutating the token")

	var publicFormat string
	var publicOut string
	public := &cobra.Command{
		Use:   "public <slot>",
		Short: "Export a slot public key",
		Long:  "Export a slot public key. On SafeNet Fusion, slots 82 through 95 support public-key export.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return c.execute(cmd, func(ctx context.Context, global app.GlobalOptions) (app.Response, error) {
				slot, err := app.ParseSlotIncludingRetired(args[0])
				if err != nil {
					return app.Response{}, err
				}
				return c.info.KeyPublic(ctx, app.ExportRequest{Global: global, Slot: slot, Format: publicFormat, Out: publicOut})
			})
		},
	}
	public.Flags().StringVar(&publicFormat, "format", "", "Export format: pem, der, or raw, base64, hex for opaque keys")
	public.Flags().StringVarP(&publicOut, "out", "o", "", "Write the public key to a file")

	var attestFormat string
	var attestOut string
	attest := &cobra.Command{
		Use:   "attest <slot>",
		Short: "Attest a slot key and export its attestation certificate",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return c.execute(cmd, func(ctx context.Context, global app.GlobalOptions) (app.Response, error) {
				slot, err := app.ParseSlot(args[0])
				if err != nil {
					return app.Response{}, err
				}
				return c.info.Attest(ctx, app.ExportRequest{Global: global, Slot: slot, Format: attestFormat, Out: attestOut})
			})
		},
	}
	attest.Flags().StringVar(&attestFormat, "format", "", "Export format: pem or der")
	attest.Flags().StringVarP(&attestOut, "out", "o", "", "Write the attestation certificate to a file")

	var deleteMGMStdin bool
	var deleteMGMEnv string
	var deleteYes bool
	var deleteDryRun bool
	var deleteAllowReplacement bool
	deleteCommand := &cobra.Command{
		Use:   "delete <slot>",
		Short: "Delete a slot key",
		Long:  "Delete a slot key. On SafeNet Fusion, this clears the selected key, certificate, and public objects. Retired slots 82 through 95 are supported on Fusion.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return c.execute(cmd, func(ctx context.Context, global app.GlobalOptions) (app.Response, error) {
				slot, err := app.ParseSlotForKeyChange(args[0])
				if err != nil {
					return app.Response{}, err
				}
				request := app.DeleteRequest{
					Global: global, Slot: slot, Yes: deleteYes,
					DryRun: deleteDryRun, AllowReplacement: deleteAllowReplacement,
				}
				return c.mutations.KeyDelete(ctx, request, c.secretRequest("management key", "Enter management key: ", deleteMGMEnv, "PIV_MANAGEMENT_KEY", deleteMGMStdin))
			})
		},
	}
	deleteCommand.Flags().BoolVar(&deleteMGMStdin, "mgm-stdin", false, "Read the management key from stdin")
	deleteCommand.Flags().StringVar(&deleteMGMEnv, "mgm-env", "", "Read the management key from the specified environment variable")
	deleteCommand.Flags().BoolVarP(&deleteYes, "yes", "y", false, "Skip the destructive-operation confirmation")
	deleteCommand.Flags().BoolVar(&deleteDryRun, "dry-run", false, "Show the planned action without mutating the token")
	deleteCommand.Flags().BoolVar(&deleteAllowReplacement, "allow-replacement", false, "Allow on-card P-256 replacement if a YubiKey reports MOVE KEY as unsupported")

	var signInput string
	var signHash string
	var signEncoding string
	var signOut string
	var signPINStdin bool
	var signPINEnv string
	sign := &cobra.Command{
		Use:   "sign <slot>",
		Short: "Sign input data with a slot key",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return c.execute(cmd, func(ctx context.Context, global app.GlobalOptions) (app.Response, error) {
				slot, err := app.ParseSlotForMutation(args[0])
				if err != nil {
					return app.Response{}, err
				}
				return c.mutations.KeySign(ctx, app.SignRequest{
					Global:    global,
					Slot:      slot,
					InputPath: signInput,
					Hash:      signHash,
					Encoding:  signEncoding,
					Out:       signOut,
					PIN:       c.secretRequest("PIN", "Enter PIN: ", signPINEnv, "PIV_PIN", signPINStdin),
					UsePIN:    c.secretSourceUsed(signPINEnv, "PIV_PIN", signPINStdin),
				})
			})
		},
	}
	sign.Flags().StringVar(&signInput, "in", "", "Read the payload to sign from a file")
	_ = sign.MarkFlagRequired("in")
	sign.Flags().StringVar(&signHash, "hash", "none", "Hash mode: none or sha256")
	sign.Flags().StringVar(&signEncoding, "encoding", "base64", "Output encoding: base64, hex, or raw")
	sign.Flags().StringVarP(&signOut, "out", "o", "", "Write the signature to a file")
	sign.Flags().BoolVar(&signPINStdin, "pin-stdin", false, "Read the PIN from stdin")
	sign.Flags().StringVar(&signPINEnv, "pin-env", "", "Read the PIN from the specified environment variable")

	var challengeHex string
	var challengeEncoding string
	var challengeOut string
	var challengePINStdin bool
	var challengePINEnv string
	challenge := &cobra.Command{
		Use:   "challenge <slot>",
		Short: "Run GENERAL AUTHENTICATE with a supplied challenge (X25519 slots perform ECDH, ML-KEM slots decapsulate)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return c.execute(cmd, func(ctx context.Context, global app.GlobalOptions) (app.Response, error) {
				slot, err := app.ParseSlotForMutation(args[0])
				if err != nil {
					return app.Response{}, err
				}
				return c.mutations.KeyChallenge(ctx, app.ChallengeRequest{
					Global:       global,
					Slot:         slot,
					ChallengeHex: challengeHex,
					Encoding:     challengeEncoding,
					Out:          challengeOut,
					PIN:          c.secretRequest("PIN", "Enter PIN: ", challengePINEnv, "PIV_PIN", challengePINStdin),
					UsePIN:       c.secretSourceUsed(challengePINEnv, "PIV_PIN", challengePINStdin),
				})
			})
		},
	}
	challenge.Flags().StringVar(&challengeHex, "challenge-hex", "", "Hexadecimal challenge input (32-byte peer public key for X25519 ECDH, 768/1088/1568-byte ciphertext for ML-KEM-512/768/1024 decapsulation)")
	_ = challenge.MarkFlagRequired("challenge-hex")
	challenge.Flags().StringVar(&challengeEncoding, "encoding", "base64", "Output encoding: base64, hex, or raw")
	challenge.Flags().StringVarP(&challengeOut, "out", "o", "", "Write the challenge response to a file")
	challenge.Flags().BoolVar(&challengePINStdin, "pin-stdin", false, "Read the PIN from stdin before authentication")
	challenge.Flags().StringVar(&challengePINEnv, "pin-env", "", "Read the PIN from the specified environment variable")

	var importAlgorithm string
	var importPath string
	var importMGMStdin bool
	var importMGMEnv string
	var importPinPolicy string
	var importTouchPolicy string
	var importDryRun bool
	importKey := &cobra.Command{
		Use:   "import <slot>",
		Short: "Import a private key into a slot",
		Long:  "Import a private key into a slot. SafeNet Fusion supports P-256, P-384, RSA-2048, and RSA-3072 in empty slots 9A, 9C, 9D, 9E, and 82–95 with default PIN and touch policies and an AES-128 management key.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return c.execute(cmd, func(ctx context.Context, global app.GlobalOptions) (app.Response, error) {
				slot, err := app.ParseSlotForKeyChange(args[0])
				if err != nil {
					return app.Response{}, err
				}
				algorithm, algorithmName, err := app.ParseKeyAlgorithm(importAlgorithm)
				if err != nil {
					return app.Response{}, err
				}
				pinPolicy, err := app.ParsePINPolicy(importPinPolicy)
				if err != nil {
					return app.Response{}, err
				}
				touchPolicy, err := app.ParseTouchPolicy(importTouchPolicy)
				if err != nil {
					return app.Response{}, err
				}
				return c.mutations.KeyImport(ctx, app.KeyImportRequest{
					Global:        global,
					Slot:          slot,
					Algorithm:     algorithm,
					AlgorithmName: algorithmName,
					Path:          importPath,
					PinPolicy:     pinPolicy,
					TouchPolicy:   touchPolicy,
					ManagementKey: c.secretRequest("management key", "Enter management key: ", importMGMEnv, "PIV_MANAGEMENT_KEY", importMGMStdin),
					DryRun:        importDryRun,
				})
			})
		},
	}
	importKey.Flags().StringVar(&importAlgorithm, "alg", "", "Key algorithm: p256, p384, rsa1024, rsa2048, rsa3072, rsa4096, ed25519, x25519, mldsa44, mldsa65, mldsa87, mlkem512, mlkem768, mlkem1024")
	_ = importKey.MarkFlagRequired("alg")
	importKey.Flags().StringVar(&importPath, "in", "", "Read a PEM or DER private key, or a seed in binary, hex, or base64 (32 bytes for Ed25519, X25519 and ML-DSA, 64 bytes for ML-KEM)")
	_ = importKey.MarkFlagRequired("in")
	importKey.Flags().BoolVar(&importMGMStdin, "mgm-stdin", false, "Read the management key from stdin")
	importKey.Flags().StringVar(&importMGMEnv, "mgm-env", "", "Read the management key from the specified environment variable")
	importKey.Flags().StringVar(&importPinPolicy, "pin-policy", "", "Slot PIN policy: never, once, or always (default omits the tag; the device applies its own default)")
	importKey.Flags().StringVar(&importTouchPolicy, "touch-policy", "", "Slot touch policy: never, always, or cached (default omits the tag; the device applies its own default)")
	importKey.Flags().BoolVar(&importDryRun, "dry-run", false, "Show the planned action without mutating the token")

	command.AddCommand(generate, public, attest, deleteCommand, sign, challenge, importKey)
	return command
}
