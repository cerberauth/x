package catalog

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/charmbracelet/x/term"
	"github.com/spf13/cobra"
)

// NewCommand returns the "catalog" command that describes the checks and
// findings of cat offline. Without a subcommand it opens the interactive
// browser on a terminal and prints both lists otherwise.
func NewCommand(cat Catalog) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "catalog",
		Short: fmt.Sprintf("Browse the checks and findings of %s offline", cat.Tool),
		Long: fmt.Sprintf(`Browse the checks %[1]s runs and the findings they report, with their
severity, CVSS vector, CWE, CAPEC and OWASP classification, without network access.

On a terminal, "%[1]s catalog" opens an interactive browser. Use the
subcommands for scripts.`, cat.Tool),
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if isTerminal(cmd.InOrStdin()) && isTerminal(cmd.OutOrStdout()) {
				return Browse(cat)
			}
			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "Findings (%d)\n\n", len(cat.Findings))
			if err := writeFindingTable(out, cat.Findings); err != nil {
				return err
			}
			checks := cat.FilterChecks(Filter{})
			fmt.Fprintf(out, "\nChecks (%d)\n\n", len(checks))
			return writeCheckTable(out, checks)
		},
	}
	cmd.AddCommand(newBrowseCommand(cat), newFindingsCommand(cat), newChecksCommand(cat), newShowCommand(cat))
	return cmd
}

func isTerminal(v any) bool {
	f, ok := v.(*os.File)
	return ok && term.IsTerminal(f.Fd())
}

func newBrowseCommand(cat Catalog) *cobra.Command {
	return &cobra.Command{
		Use:   "browse",
		Short: "Open the interactive browser",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			return Browse(cat)
		},
	}
}

type listFlags struct {
	filter Filter
	json   bool
}

func (lf *listFlags) register(cmd *cobra.Command) {
	f := cmd.Flags()
	f.StringVarP(&lf.filter.Query, "search", "s", "", "keep entries whose ID, name, description, tags or classification contain this text")
	f.StringVar(&lf.filter.Tag, "tag", "", "keep entries with this tag")
	f.StringVar(&lf.filter.CWE, "cwe", "", "keep findings with this CWE (e.g. CWE-345 or 345)")
	f.StringVar(&lf.filter.OWASP, "owasp", "", "keep findings with this OWASP category (e.g. API2:2023)")
	f.StringVar(&lf.filter.Severity, "severity", "", "keep findings with this severity (critical, high, medium, low, info)")
	f.Float64Var(&lf.filter.MinCVSS, "min-cvss", 0, "keep findings with at least this CVSS score")
	f.BoolVar(&lf.json, "json", false, "print JSON")
}

func newFindingsCommand(cat Catalog) *cobra.Command {
	var lf listFlags
	cmd := &cobra.Command{
		Use:     "findings",
		Aliases: []string{"finding"},
		Short:   "List the findings checks can report",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			findings := cat.FilterFindings(lf.filter)
			if lf.json {
				return writeJSON(cmd.OutOrStdout(), nonNil(findings))
			}
			return writeFindingTable(cmd.OutOrStdout(), findings)
		},
	}
	lf.register(cmd)
	return cmd
}

func newChecksCommand(cat Catalog) *cobra.Command {
	var lf listFlags
	cmd := &cobra.Command{
		Use:     "checks",
		Aliases: []string{"check"},
		Short:   "List the checks",
		Long:    "List the checks. The finding filters (--cwe, --owasp, --severity, --min-cvss) keep the checks that report a matching finding.",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			checks := cat.FilterChecks(lf.filter)
			if lf.json {
				return writeJSON(cmd.OutOrStdout(), nonNil(checks))
			}
			return writeCheckTable(cmd.OutOrStdout(), checks)
		},
	}
	lf.register(cmd)
	cmd.Flags().BoolVar(&lf.filter.Internal, "all", false, "include internal checks")
	return cmd
}

func newShowCommand(cat Catalog) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:               "show <check-or-finding-id>",
		Short:             "Describe a check or a finding",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeIDs(cat),
		RunE: func(cmd *cobra.Command, args []string) error {
			return show(cmd.OutOrStdout(), cat, args[0], asJSON)
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	return cmd
}

func completeIDs(cat Catalog) cobra.CompletionFunc {
	return func(_ *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		if len(args) > 0 {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		var ids []string
		add := func(id, name string) {
			if strings.HasPrefix(id, toComplete) {
				ids = append(ids, id+"\t"+name)
			}
		}
		for _, c := range cat.Checks {
			add(c.ID, c.Name)
		}
		for _, f := range cat.Findings {
			add(f.ID, f.Name)
		}
		return ids, cobra.ShellCompDirectiveNoFileComp
	}
}

func show(out io.Writer, cat Catalog, id string, asJSON bool) error {
	chk, isCheck := cat.Check(id)
	fi, isFinding := cat.Finding(id)
	if !isCheck && !isFinding {
		return fmt.Errorf("no check or finding %q; list them with \"%s catalog checks\" and \"%s catalog findings\"", id, cat.Tool, cat.Tool)
	}
	if asJSON {
		v := map[string]any{}
		if isCheck {
			v["check"] = chk
		}
		if isFinding {
			v["finding"] = fi
		}
		return writeJSON(out, v)
	}
	var parts []string
	if isCheck {
		s, _ := cat.renderCheck(chk, plainStyler())
		parts = append(parts, s)
	}
	if isFinding {
		s, _ := cat.renderFinding(fi, plainStyler())
		parts = append(parts, s)
	}
	_, err := io.WriteString(out, strings.Join(parts, "\n"))
	return err
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
