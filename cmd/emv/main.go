package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"

	"github.com/smartcard-go/clikit/cobrax"
	"github.com/smartcard-go/clikit/sheet"
	"github.com/smartcard-go/emv"
	"github.com/smartcard-go/pcsc"
	"github.com/spf13/cobra"
)

var (
	version = "dev"
	commit  = "none"
)

func main() {
	root := newRootCmd()
	os.Exit(cobrax.Main(root, os.Args[1:]))
}

func listReaders(ctx context.Context) ([]string, error) {
	rs, err := pcsc.ReadersContext(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]string, len(rs))
	for i, r := range rs {
		out[i] = string(r)
	}
	return out, nil
}

func newRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:   "emv",
		Short: "Read-only EMV payment card inspector",
		Long:  "Inspect EMV payment cards (Visa, Mastercard, American Express, etc.) over PC/SC. Never sends VERIFY (PIN) or GENERATE AC.",
	}
	root.SetOut(os.Stdout)
	root.SetErr(os.Stderr)

	root.AddCommand(
		newReadersCmd(),
		newInspectCmd(),
		&cobra.Command{
			Use:   "version",
			Short: "Print version information",
			Args:  cobra.NoArgs,
			RunE: func(cmd *cobra.Command, _ []string) error {
				_, err := fmt.Fprintf(cmd.OutOrStdout(), "emv %s (%s)\n", version, commit)
				return err
			},
		},
	)
	cobrax.ApplyNoFileCompletions(root)
	return root
}

func newReadersCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "readers",
		Short: "List available PC/SC readers",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			names, err := listReaders(cmd.Context())
			if err != nil {
				return err
			}
			if len(names) == 0 {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), "No PC/SC readers found.")
				return err
			}
			s := sheet.New(cmd.OutOrStdout())
			s.Header("#", "READER")
			for i, n := range names {
				s.Row(fmt.Sprintf("%d", i), n)
			}
			return s.Flush()
		},
	}
}

func newInspectCmd() *cobra.Command {
	var (
		reader      string
		contactless bool
		allowGPO    bool
		showPAN     bool
		aid         string
		asJSON      bool
	)
	cmd := &cobra.Command{
		Use:   "inspect",
		Short: "Inspect an EMV card (read-only)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			names, err := listReaders(ctx)
			if err != nil {
				return err
			}
			name, err := cobrax.SelectReader(names, reader)
			if err != nil {
				return err
			}
			conn, err := pcsc.Reader(name).Connect(ctx)
			if err != nil {
				return err
			}
			defer func() { _ = conn.Close() }()

			var apps []emv.ApplicationInfo
			if err := conn.Transact(ctx, func(tx *pcsc.Tx) error {
				var err error
				apps, err = emv.Open(tx).Inspect(ctx, emv.InspectOptions{
					Contactless: contactless,
					AllowGPO:    allowGPO,
					AID:         aid,
				})
				return err
			}); err != nil {
				return err
			}

			for i := range apps {
				if !showPAN {
					apps[i].PAN = emv.MaskPAN(apps[i].PAN)
				}
			}
			if asJSON {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				return enc.Encode(apps)
			}

			s := sheet.New(cmd.OutOrStdout())
			for i, a := range apps {
				if i > 0 {
					s.Section(a.Label)
				}
				s.Row("Reader", name)
				if a.Scheme != "" {
					s.Row("Scheme", a.Scheme)
				}
				s.Row("AID", a.AID)
				if a.Label != "" {
					s.Row("Label", a.Label)
				}
				if a.PreferredName != "" && a.PreferredName != a.Label {
					s.Row("Preferred Name", a.PreferredName)
				}
				if a.PAN != "" {
					s.Row("PAN", a.PAN)
				}
				if a.CardholderName != "" {
					s.Row("Cardholder", a.CardholderName)
				}
				if a.ExpiryDate != "" {
					s.Row("Expiry", a.ExpiryDate)
				}
				if a.EffectiveDate != "" {
					s.Row("Effective", a.EffectiveDate)
				}
				if a.IssuerCountry != "" {
					s.Row("Country", a.IssuerCountry)
				}
				if a.CurrencyCode != "" {
					s.Row("Currency", a.CurrencyCode)
				}
				if a.ServiceCode != "" {
					s.Row("Service Code", a.ServiceCode)
				}
				if a.PINTryCounter != nil {
					s.Row("PIN Tries Left", fmt.Sprintf("%d", *a.PINTryCounter))
				}
				if a.ATC != nil {
					s.Row("ATC", fmt.Sprintf("%d", *a.ATC))
				}
				if a.LastOnlineATC != nil {
					s.Row("Last Online ATC", fmt.Sprintf("%d", *a.LastOnlineATC))
				}
				s.Row("Certificates", fmt.Sprintf("issuer=%v icc=%v", a.HasIssuerCert, a.HasICCCert))
				s.Row("Records Read", fmt.Sprintf("%d (gpo=%v)", a.RecordsRead, a.UsedGPO))

				if len(a.CVMList) > 0 {
					s.Section("CVM List")
					s.Header("#", "METHOD", "CONDITION")
					for j, r := range a.CVMList {
						s.Row(fmt.Sprintf("%d", j+1), r.Method, r.Condition)
					}
				}
				if len(a.TransactionLog) > 0 {
					s.Section("Transaction Log")
					s.Header("DATE", "AMOUNT", "CURRENCY", "COUNTRY")
					for _, lr := range a.TransactionLog {
						s.Row(lr.Date, lr.Amount, lr.Currency, lr.Country)
					}
				}
			}
			if err := s.Flush(); err != nil {
				return err
			}
			if !allowGPO && apps[0].RecordsRead == 0 {
				_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "tip: no records found without GPO; re-run with --gpo to read the card's AFL (increments ATC by 1 on some cards)")
			}
			return nil
		},
	}
	cmd.Flags().StringVarP(&reader, "reader", "r", "", "PC/SC reader index or substring")
	cmd.Flags().BoolVar(&contactless, "contactless", false, "Use PPSE (2PAY.SYS.DDF01) instead of PSE")
	cmd.Flags().BoolVar(&allowGPO, "gpo", false, "Send GET PROCESSING OPTIONS to read AFL (may increment ATC)")
	cmd.Flags().BoolVar(&showPAN, "show-pan", false, "Show unmasked card number (PAN)")
	cmd.Flags().StringVar(&aid, "aid", "", "Inspect only a specific hex AID")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output JSON")
	cobrax.RegisterFlagCompletions(cmd, map[string]cobrax.CompletionFunc{
		"reader": cobrax.CompleteDynamicList(cobrax.DefaultCompletionTimeout, listReaders),
	})
	return cmd
}
