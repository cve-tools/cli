package main

import (
	"errors"
	"fmt"
	"math"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/wippy-projects/cvetools-cli/internal/api"
	"github.com/wippy-projects/cvetools-cli/internal/config"
	"github.com/wippy-projects/cvetools-cli/internal/output"
	"github.com/wippy-projects/cvetools-cli/internal/sbom"
	"github.com/wippy-projects/cvetools-cli/internal/scan"
)

var (
	flagAPIKey string
	flagAPIURL string
	flagJSON   bool
)

func main() {
	if err := newRoot().Execute(); err != nil {
		output.Errorf("%v", err)
		os.Exit(1)
	}
}

// newRoot builds the command tree. A command reports a failure by returning
// the error: main prints it once and exits with 1, so scripts and CI see it.
func newRoot() *cobra.Command {
	root := &cobra.Command{
		Use:           "cvetools",
		Short:         "CVE Tools CLI — vulnerability intelligence from your terminal",
		SilenceErrors: true, // main prints
		// Runs after flags and arguments are parsed: the usage text helps with a
		// mistyped command, not with an error of the server.
		PersistentPreRun: func(cmd *cobra.Command, _ []string) { cmd.SilenceUsage = true },
	}

	root.PersistentFlags().StringVar(&flagAPIKey, "api-key", "", "API key (overrides config and env)")
	root.PersistentFlags().StringVar(&flagAPIURL, "api-url", "", "API base URL (overrides config and env)")
	root.PersistentFlags().BoolVar(&flagJSON, "json", false, "output as JSON")

	// --- auth ---
	authCmd := &cobra.Command{Use: "auth", Short: "Manage authentication"}

	keysCmd := &cobra.Command{Use: "keys", Short: "Manage API keys"}

	keysCreateCmd := &cobra.Command{
		Use:   "create <name>",
		Short: "Create a new API key (done in your profile on cve.tools)",
		Args:  cobra.MinimumNArgs(1),
		RunE:  keysCreate,
	}
	keysCreateCmd.Flags().String("expires", "", "expiry timestamp (ISO8601, e.g. 2026-12-31T23:59:59Z)")
	keysCreateCmd.Flags().StringSlice("scope", nil, "scope(s) — repeat or comma-separate (default: read)")

	keysCmd.AddCommand(
		&cobra.Command{Use: "list", Short: "List your active API keys", RunE: keysList},
		keysCreateCmd,
		&cobra.Command{
			Use:   "revoke <id>",
			Short: "Revoke an API key by id",
			Args:  cobra.ExactArgs(1),
			RunE:  keysRevoke,
		},
		&cobra.Command{
			Use:   "rename <id> <new-name>",
			Short: "Rename an API key",
			Args:  cobra.ExactArgs(2),
			RunE:  keysRename,
		},
	)

	authCmd.AddCommand(
		&cobra.Command{
			Use:   "login",
			Short: "Save your API key",
			RunE:  authLogin,
		},
		&cobra.Command{
			Use:   "logout",
			Short: "Remove saved API key",
			RunE:  authLogout,
		},
		&cobra.Command{
			Use:   "whoami",
			Short: "Show current authenticated user",
			RunE:  authWhoAmI,
		},
		keysCmd,
	)

	// --- cve ---
	cveCmd := &cobra.Command{Use: "cve", Short: "Browse and search CVEs"}

	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List recent CVEs",
		RunE:  cveList,
	}
	listCmd.Flags().Int("limit", 20, "results per page (max 100)")
	listCmd.Flags().Int("page", 1, "page number")
	listCmd.Flags().String("priority", "", "filter by priority (critical, high, medium, low)")
	listCmd.Flags().String("year", "", "filter by year (e.g. 2024)")
	listCmd.Flags().Bool("kev", false, "only CISA KEV entries")
	listCmd.Flags().Bool("has-exploit", false, "only CVEs with known exploits")
	listCmd.Flags().String("sort", "date", "sort by: date, cvss, epss")

	showCmd := &cobra.Command{
		Use:   "show <CVE-ID>",
		Short: "Show detailed CVE information",
		Args:  cobra.ExactArgs(1),
		RunE:  cveShow,
	}

	searchCmd := &cobra.Command{
		Use:   "search <query>",
		Short: "Full-text search for CVEs",
		Args:  cobra.MinimumNArgs(1),
		RunE:  cveSearch,
	}
	searchCmd.Flags().Int("limit", 20, "results per page (max 100)")
	searchCmd.Flags().Int("page", 1, "page number")
	searchCmd.Flags().String("priority", "", "filter by priority")
	searchCmd.Flags().String("year", "", "filter by year")
	searchCmd.Flags().Bool("kev", false, "only CISA KEV entries")
	searchCmd.Flags().Bool("has-exploit", false, "only with known exploits")
	searchCmd.Flags().String("vendor", "", "filter by vendor")
	searchCmd.Flags().Float64("cvss-min", 0, "minimum CVSS score")
	searchCmd.Flags().Float64("cvss-max", 0, "maximum CVSS score")

	cveCmd.AddCommand(listCmd, showCmd, searchCmd)

	// --- stats ---
	statsCmd := &cobra.Command{
		Use:   "stats",
		Short: "Show CVE database statistics",
		RunE:  statsOverview,
	}

	// --- stack ---
	stackCmd := &cobra.Command{Use: "stack", Short: "Manage your watched stack (vendors/products)"}

	stackListCmd := &cobra.Command{Use: "list", Short: "List your stack entries", RunE: stackList}

	stackAddCmd := &cobra.Command{
		Use:   "add <vendor>",
		Short: "Add a vendor (optionally a product/version) to your stack",
		Args:  cobra.MinimumNArgs(1),
		RunE:  stackAdd,
	}
	stackAddCmd.Flags().String("product", "", "narrow to a product")
	stackAddCmd.Flags().String("version", "", "product version")

	stackRmCmd := &cobra.Command{
		Use:   "rm <id>",
		Short: "Remove a stack entry by id",
		Args:  cobra.ExactArgs(1),
		RunE:  stackRemove,
	}

	stackClearCmd := &cobra.Command{Use: "clear", Short: "Remove all stack entries", RunE: stackClear}
	stackClearCmd.Flags().String("source", "", "only clear entries from this source (e.g. sbom, os-scan)")
	stackClearCmd.Flags().Bool("yes", false, "skip confirmation")

	stackImportCmd := &cobra.Command{
		Use:   "import",
		Short: "Import an SBOM (CycloneDX / SPDX) into your stack",
		RunE:  stackImport,
	}
	stackImportCmd.Flags().String("sbom", "", "path to a CycloneDX or SPDX SBOM file (required)")
	stackImportCmd.Flags().Bool("dry-run", false, "show what would be imported, don't push")

	stackScanCmd := &cobra.Command{
		Use:   "scan",
		Short: "Scan this host's installed packages into your stack",
		RunE:  stackScan,
	}
	stackScanCmd.Flags().Bool("all", false, "include every package (default: only CVE-relevant ones)")
	stackScanCmd.Flags().Bool("dry-run", false, "show what was detected, don't push")
	stackScanCmd.Flags().String("host", "", "host label for provenance (default: hostname)")

	stackVulnsCmd := &cobra.Command{
		Use:   "vulns",
		Short: "Show CVEs affecting your stack, ranked by exploitability",
		RunE:  stackVulns,
	}
	stackVulnsCmd.Flags().Int("limit", 50, "max results")
	stackVulnsCmd.Flags().Bool("kev", false, "only CISA KEV entries")
	stackVulnsCmd.Flags().Bool("has-exploit", false, "only CVEs with a public exploit")

	stackCmd.AddCommand(stackListCmd, stackAddCmd, stackRmCmd, stackClearCmd, stackImportCmd, stackScanCmd, stackVulnsCmd)

	root.AddCommand(authCmd, cveCmd, statsCmd, stackCmd)
	return root
}

// ---------- helpers ----------

func newClient() *api.Client {
	cfg := config.Load()
	apiKey := cfg.APIKey
	baseURL := cfg.BaseURL

	if flagAPIKey != "" {
		apiKey = flagAPIKey
	}
	if flagAPIURL != "" {
		baseURL = flagAPIURL
	}

	return api.NewClient(baseURL, apiKey)
}

func requireAuth() *api.Client {
	c := newClient()
	if c.APIKey == "" {
		output.Errorf("Not authenticated. Run: cvetools auth login, or set CVETOOLS_API_KEY")
		os.Exit(1)
	}
	return c
}

func formatDate(s string) string {
	if s == "" {
		return "—"
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		// Try without timezone
		t, err = time.Parse("2006-01-02T15:04:05", s)
		if err != nil {
			return s
		}
	}
	return t.Format("Jan 02 2006")
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max-3] + "..."
}

// ---------- auth commands ----------

func authLogin(_ *cobra.Command, _ []string) error {
	fmt.Print("Enter your API key: ")
	var key string
	if _, err := fmt.Scanln(&key); err != nil {
		return fmt.Errorf("read input: %w", err)
	}

	key = strings.TrimSpace(key)
	if key == "" {
		return errors.New("API key cannot be empty")
	}

	cfg := config.Load()
	cfg.APIKey = key
	if flagAPIURL != "" {
		cfg.BaseURL = flagAPIURL
	}

	// Validate the key
	c := api.NewClient(cfg.BaseURL, key)
	profile, err := c.WhoAmI()
	if err != nil {
		return fmt.Errorf("authentication failed: %w", err)
	}

	if err := cfg.Save(); err != nil {
		return fmt.Errorf("save config: %w", err)
	}

	output.Infof("Authenticated as %s (%s)", profile.User.FullName, profile.User.Email)
	output.Infof("Config saved to %s", config.Path())
	return nil
}

func authLogout(_ *cobra.Command, _ []string) error {
	if err := config.Clear(); err != nil {
		if os.IsNotExist(err) {
			output.Infof("Already logged out.")
			return nil
		}
		return fmt.Errorf("remove config: %w", err)
	}
	output.Infof("Logged out. Config removed.")
	return nil
}

func authWhoAmI(_ *cobra.Command, _ []string) error {
	c := requireAuth()
	profile, err := c.WhoAmI()
	if err != nil {
		return err
	}

	if flagJSON {
		return output.PrintJSON(profile)
	}

	fmt.Println(output.Bold("Authenticated User"))
	fmt.Println()
	output.PrintKeyValue("Name", profile.User.FullName)
	output.PrintKeyValue("Email", profile.User.Email)
	output.PrintKeyValue("User ID", profile.User.UserID)
	output.PrintKeyValue("Status", profile.User.Status)
	output.PrintKeyValue("Admin", fmt.Sprintf("%v", profile.Security.IsAdmin))
	if len(profile.Security.Groups) > 0 {
		output.PrintKeyValue("Groups", strings.Join(profile.Security.Groups, ", "))
	}
	return nil
}

// ---------- auth keys commands ----------

func keysList(_ *cobra.Command, _ []string) error {
	c := requireAuth()
	keys, err := c.ListAPIKeys()
	if err != nil {
		return err
	}
	if flagJSON {
		return output.PrintJSON(keys)
	}
	if len(keys) == 0 {
		output.Infof("No API keys.")
		return nil
	}
	headers := []string{"ID", "NAME", "PREFIX", "SCOPES", "LAST USED", "EXPIRES", "CREATED"}
	rows := make([][]string, 0, len(keys))
	for _, k := range keys {
		rows = append(rows, []string{
			truncate(k.ID, 12),
			truncate(k.Name, 24),
			k.KeyPrefix,
			strings.Join(k.Scopes, ","),
			formatDate(k.LastUsedAt),
			formatDate(k.ExpiresAt),
			formatDate(k.CreatedAt),
		})
	}
	output.PrintTable(headers, rows)
	return nil
}

func keysCreate(cmd *cobra.Command, args []string) error {
	c := requireAuth()
	name := strings.Join(args, " ")

	expires, _ := cmd.Flags().GetString("expires")
	scopes, _ := cmd.Flags().GetStringSlice("scope")

	result, err := c.CreateAPIKey(name, scopes, expires)
	if err != nil {
		return err
	}
	if flagJSON {
		return output.PrintJSON(result)
	}

	fmt.Println(output.Bold("API Key Created"))
	fmt.Println()
	output.PrintKeyValue("ID", result.ID)
	output.PrintKeyValue("Name", result.Name)
	output.PrintKeyValue("Scopes", strings.Join(result.Scopes, ", "))
	if result.ExpiresAt != "" {
		output.PrintKeyValue("Expires", formatDate(result.ExpiresAt))
	}
	fmt.Println()
	fmt.Println(output.Bold("Secret (shown ONCE — copy it now):"))
	fmt.Println("  " + result.Key)
	fmt.Println()
	return nil
}

func keysRevoke(_ *cobra.Command, args []string) error {
	c := requireAuth()
	if err := c.RevokeAPIKey(args[0]); err != nil {
		return err
	}
	output.Infof("Revoked key %s", args[0])
	return nil
}

func keysRename(_ *cobra.Command, args []string) error {
	c := requireAuth()
	if err := c.RenameAPIKey(args[0], args[1]); err != nil {
		return err
	}
	output.Infof("Renamed key %s → %s", args[0], args[1])
	return nil
}

// ---------- cve commands ----------

func cveList(cmd *cobra.Command, _ []string) error {
	c := requireAuth()

	params := url.Values{}

	if v, _ := cmd.Flags().GetInt("limit"); v > 0 {
		params.Set("limit", fmt.Sprintf("%d", v))
	}
	if v, _ := cmd.Flags().GetInt("page"); v > 1 {
		params.Set("page", fmt.Sprintf("%d", v))
	}
	if v, _ := cmd.Flags().GetString("priority"); v != "" {
		params.Set("priority", v)
	}
	if v, _ := cmd.Flags().GetString("year"); v != "" {
		params.Set("year", v)
	}
	if v, _ := cmd.Flags().GetBool("kev"); v {
		params.Set("in_kev", "1")
	}
	if v, _ := cmd.Flags().GetBool("has-exploit"); v {
		params.Set("has_exploit", "1")
	}

	sortBy, _ := cmd.Flags().GetString("sort")
	switch sortBy {
	case "cvss":
		params.Set("sort_by", "cvss_score")
	case "epss":
		params.Set("sort_by", "epss_score")
	default:
		params.Set("sort_by", "date_published")
	}
	params.Set("sort_dir", "desc")

	result, err := c.ListCVEs(params)
	if err != nil {
		return err
	}

	if flagJSON {
		return output.PrintJSON(result)
	}

	printCVEList(result)
	return nil
}

func cveShow(_ *cobra.Command, args []string) error {
	c := requireAuth()

	cveID := strings.ToUpper(args[0])
	detail, err := c.GetCVE(cveID)
	if err != nil {
		return err
	}

	if flagJSON {
		return output.PrintJSON(detail)
	}

	printCVEDetail(detail)
	return nil
}

func cveSearch(cmd *cobra.Command, args []string) error {
	c := requireAuth()

	params := url.Values{}
	params.Set("q", strings.Join(args, " "))

	if v, _ := cmd.Flags().GetInt("limit"); v > 0 {
		params.Set("limit", fmt.Sprintf("%d", v))
	}
	if v, _ := cmd.Flags().GetInt("page"); v > 1 {
		params.Set("page", fmt.Sprintf("%d", v))
	}
	if v, _ := cmd.Flags().GetString("priority"); v != "" {
		params.Set("priority", v)
	}
	if v, _ := cmd.Flags().GetString("year"); v != "" {
		params.Set("year", v)
	}
	if v, _ := cmd.Flags().GetBool("kev"); v {
		params.Set("in_kev", "1")
	}
	if v, _ := cmd.Flags().GetBool("has-exploit"); v {
		params.Set("has_exploit", "1")
	}
	if v, _ := cmd.Flags().GetString("vendor"); v != "" {
		params.Set("vendor", v)
	}
	if v, _ := cmd.Flags().GetFloat64("cvss-min"); v > 0 {
		params.Set("cvss_min", fmt.Sprintf("%.1f", v))
	}
	if v, _ := cmd.Flags().GetFloat64("cvss-max"); v > 0 {
		params.Set("cvss_max", fmt.Sprintf("%.1f", v))
	}

	result, err := c.SearchCVEs(params)
	if err != nil {
		return err
	}

	if flagJSON {
		return output.PrintJSON(result)
	}

	printCVEList(result)
	return nil
}

// ---------- stats command ----------

func statsOverview(_ *cobra.Command, _ []string) error {
	c := requireAuth()

	stats, err := c.StatsOverview()
	if err != nil {
		return err
	}

	if flagJSON {
		return output.PrintJSON(stats)
	}

	fmt.Println(output.Bold("CVE Database Overview"))
	fmt.Println()
	output.PrintKeyValue("Total CVEs", fmt.Sprintf("%d", stats.Total))
	output.PrintKeyValue("In CISA KEV", fmt.Sprintf("%d", stats.InKEV))
	output.PrintKeyValue("High EPSS", fmt.Sprintf("%d", stats.HighEPSS))
	output.PrintKeyValue("With Exploits", fmt.Sprintf("%d", stats.WithExploits))

	if len(stats.ByPriority) > 0 {
		output.PrintSection("By Priority")
		for _, p := range []string{"critical", "high", "medium", "low"} {
			if count, ok := stats.ByPriority[p]; ok {
				fmt.Printf("  %s  %d\n", output.ColorPriority(fmt.Sprintf("%-10s", p)), count)
			}
		}
	}

	if len(stats.ByExploitSource) > 0 {
		output.PrintSection("Exploit Sources")
		for source, count := range stats.ByExploitSource {
			fmt.Printf("  %-16s  %d\n", source, count)
		}
	}

	if len(stats.ByProductType) > 0 {
		output.PrintSection("By Product Type")
		for ptype, count := range stats.ByProductType {
			fmt.Printf("  %-16s  %d\n", ptype, count)
		}
	}

	fmt.Println()
	return nil
}

// ---------- print helpers ----------

func printCVEList(result *api.CVEListResponse) {
	headers := []string{"ID", "CVSS", "PRIORITY", "EPSS", "KEV", "PUBLISHED", "TITLE"}
	rows := make([][]string, 0, len(result.Items))

	for _, item := range result.Items {
		kev := ""
		if item.InKEV {
			kev = "✓"
		}

		cvss := "—"
		if item.CVSSScore > 0 {
			cvss = fmt.Sprintf("%.1f", item.CVSSScore)
		}

		epss := "—"
		if item.EPSSScore > 0 {
			epss = fmt.Sprintf("%.2f", item.EPSSScore)
		}

		rows = append(rows, []string{
			item.ID,
			cvss,
			output.ColorPriority(item.Priority),
			epss,
			kev,
			formatDate(item.DatePublished),
			truncate(item.Title, 50),
		})
	}

	output.PrintTable(headers, rows)

	fmt.Printf("\nPage %d/%d (total: %d)\n", result.Page, result.TotalPages, result.Total)
}

func printCVEDetail(d *api.CVEDetail) {
	// Header
	title := d.Title
	if title == "" && len(d.Descriptions) > 0 {
		title = truncate(d.Descriptions[0].Value, 80)
	}
	fmt.Printf("%s — %s\n", output.Bold(d.ID), title)
	fmt.Println(strings.Repeat("═", 60))
	fmt.Println()

	// Core fields
	output.PrintKeyValue("Priority", output.ColorPriority(d.Priority))

	if d.CVSSScore > 0 {
		cvssStr := fmt.Sprintf("%.1f (%s)", d.CVSSScore, output.ColorSeverity(d.CVSSSeverity))
		if d.CVSSVector != "" {
			cvssStr += " — " + d.CVSSVector
		}
		output.PrintKeyValue("CVSS", cvssStr)
	}

	if d.EPSSScore > 0 {
		output.PrintKeyValue("EPSS", fmt.Sprintf("%.4f (%s percentile)", d.EPSSScore, ordinalPercentile(d.EPSSPercentile)))
	}

	if d.InKEV {
		kevStr := "Yes"
		if d.KEVDateAdded != "" {
			kevStr += " (added " + formatDate(d.KEVDateAdded) + ")"
		}
		if d.KEVRansomwareUse {
			kevStr += " — ransomware: Known"
		}
		output.PrintKeyValue("KEV", kevStr)
	}

	output.PrintKeyValue("Published", formatDate(d.DatePublished))
	output.PrintKeyValue("Updated", formatDate(d.DateUpdated))

	if len(d.Sources) > 0 {
		names := make([]string, len(d.Sources))
		for i, s := range d.Sources {
			names[i] = s.Source
		}
		output.PrintKeyValue("Sources", strings.Join(names, ", "))
	}

	// Description
	for _, desc := range d.Descriptions {
		if desc.Lang == "en" || len(d.Descriptions) == 1 {
			output.PrintSection("Description")
			// Word-wrap at ~78 chars with indent
			words := strings.Fields(desc.Value)
			line := "  "
			for _, w := range words {
				if len(line)+len(w)+1 > 80 {
					fmt.Println(line)
					line = "  "
				}
				if line == "  " {
					line += w
				} else {
					line += " " + w
				}
			}
			if line != "  " {
				fmt.Println(line)
			}
			break
		}
	}

	// AI Summary
	if d.AISummary != "" {
		output.PrintSection("AI Summary")
		fmt.Printf("  %s\n", d.AISummary)
	}

	// Affected products
	if len(d.Affected) > 0 {
		output.PrintSection("Affected Products")
		for _, a := range d.Affected {
			versions := make([]string, 0, len(a.AffectedVersions))
			for _, v := range a.AffectedVersions {
				versions = append(versions, v.Version)
			}
			vStr := ""
			if len(versions) > 0 {
				vStr = " (" + strings.Join(versions, ", ") + ")"
			}
			output.PrintBullet(fmt.Sprintf("%s / %s%s", a.Vendor, a.Product, vStr))
		}
	}

	// Weaknesses
	if len(d.Weaknesses) > 0 {
		output.PrintSection("Weaknesses")
		for _, w := range d.Weaknesses {
			output.PrintBullet(fmt.Sprintf("%s — %s", output.Cyan(w.CWEID), w.WeaknessName))
		}
	}

	// Attack techniques
	if len(d.AttackTechniques) > 0 {
		output.PrintSection("ATT&CK Techniques")
		for _, t := range d.AttackTechniques {
			output.PrintBullet(fmt.Sprintf("%s %s [%s]", t.TechniqueID, t.TechniqueName, t.TacticName))
		}
	}

	// References (top 10)
	if len(d.References) > 0 {
		output.PrintSection("References")
		limit := len(d.References)
		if limit > 10 {
			limit = 10
		}
		for _, r := range d.References[:limit] {
			tags := ""
			if len(r.Tags) > 0 {
				tags = " [" + strings.Join(r.Tags, ", ") + "]"
			}
			output.PrintBullet(r.URL + tags)
		}
		if len(d.References) > 10 {
			fmt.Printf("  ... and %d more\n", len(d.References)-10)
		}
	}

	// Exploits
	if len(d.ExploitLinks) > 0 {
		output.PrintSection(fmt.Sprintf("Exploits (%d)", len(d.ExploitLinks)))
		for _, e := range d.ExploitLinks {
			desc := e.Description
			if desc == "" {
				desc = e.URL
			}
			source := e.Source
			if e.GitHubRepo != "" {
				source = fmt.Sprintf("github: %s", e.GitHubRepo)
				if e.GitHubStars > 0 {
					source += fmt.Sprintf(" (★ %d)", e.GitHubStars)
				}
			}
			if e.ExploitDBID != "" {
				source = fmt.Sprintf("exploit-db #%s", e.ExploitDBID)
			}
			output.PrintBullet(fmt.Sprintf("%s — %s", source, truncate(desc, 60)))
		}
	}

	// Nuclei templates
	if len(d.NucleiTemplates) > 0 {
		output.PrintSection("Nuclei Templates")
		for _, t := range d.NucleiTemplates {
			verified := ""
			if t.Verified {
				verified = " ✓"
			}
			output.PrintBullet(fmt.Sprintf("%s [%s]%s by %s", t.Name, t.Severity, verified, t.Author))
		}
	}

	// Solutions
	if d.Remediations != nil && len(d.Remediations.Solutions) > 0 {
		output.PrintSection("Solutions")
		for _, s := range d.Remediations.Solutions {
			fmt.Printf("  %s\n", truncate(s.Value, 200))
		}
	}

	fmt.Println()
}

// ── stack commands ──────────────────────────────────────────

func stackList(_ *cobra.Command, _ []string) error {
	c := requireAuth()
	res, err := c.GetStack()
	if err != nil {
		return err
	}
	if flagJSON {
		return output.PrintJSON(res)
	}
	total := len(res.Entries) + len(res.Unmatched)
	if total == 0 {
		output.Infof("Your stack is empty. Add one: cvetools stack add <vendor>")
		return nil
	}
	rows := make([][]string, 0, total)
	for _, e := range res.Entries {
		product := e.Product
		if product == "" {
			product = "(all)"
		}
		rows = append(rows, []string{e.ID, e.Vendor, product, dash(e.Version), e.Source, "yes"})
	}
	for _, e := range res.Unmatched {
		name := e.RawName
		if name == "" {
			name = e.Vendor
		}
		rows = append(rows, []string{e.ID, name, dash(e.Product), dash(e.Version), e.Source, "no"})
	}
	output.PrintTable([]string{"ID", "VENDOR", "PRODUCT", "VERSION", "SOURCE", "MATCHED"}, rows)
	if len(res.Unmatched) == 0 {
		output.Infof("\n%d entries.", total)
		return nil
	}
	output.Infof("\n%d entries: %d matched, %d not matched to a known product (no CVEs are shown for those).",
		total, len(res.Entries), len(res.Unmatched))
	return nil
}

func stackAdd(cmd *cobra.Command, args []string) error {
	c := requireAuth()
	product, _ := cmd.Flags().GetString("product")
	version, _ := cmd.Flags().GetString("version")
	e := api.StackEntryInput{Vendor: args[0], Product: product, Version: version, Source: "manual"}
	if err := c.AddStackEntry(e); err != nil {
		return err
	}
	label := e.Vendor
	if product != "" {
		label += "/" + product
	}
	if version != "" {
		label += " " + version
	}
	output.Infof("Added %s to your stack.", label)
	return nil
}

func stackRemove(_ *cobra.Command, args []string) error {
	c := requireAuth()
	if err := c.DeleteStackEntry(args[0]); err != nil {
		return err
	}
	output.Infof("Removed %s.", args[0])
	return nil
}

func stackClear(cmd *cobra.Command, _ []string) error {
	c := requireAuth()
	yes, _ := cmd.Flags().GetBool("yes")
	source, _ := cmd.Flags().GetString("source")
	if !yes {
		target := "your entire stack"
		if source != "" {
			target = "all '" + source + "' entries"
		}
		fmt.Printf("Remove %s? [y/N]: ", target)
		var answer string
		_, _ = fmt.Scanln(&answer)
		if !strings.EqualFold(strings.TrimSpace(answer), "y") {
			output.Infof("Cancelled.")
			return nil
		}
	}
	params := url.Values{}
	if source != "" {
		params.Set("source", source)
	}
	if err := c.ClearStack(params); err != nil {
		return err
	}
	output.Infof("Cleared.")
	return nil
}

func stackImport(cmd *cobra.Command, _ []string) error {
	path, _ := cmd.Flags().GetString("sbom")
	if path == "" {
		return errors.New("--sbom <file> is required")
	}
	entries, err := sbom.Parse(path)
	if err != nil {
		return err
	}
	if len(entries) == 0 {
		output.Infof("No components found in %s.", path)
		return nil
	}
	dryRun, _ := cmd.Flags().GetBool("dry-run")
	if dryRun {
		output.Infof("Would import %d component(s) from %s:", len(entries), path)
		printStackInputs(entries)
		return nil
	}
	c := requireAuth()
	res, err := c.BulkUpsertStack(entries)
	if err != nil {
		return err
	}
	output.Infof("Imported %d component(s) from %s (%d rejected).", res.Upserted, path, len(res.Rejected))
	if res.LimitSkipped > 0 {
		lim := ""
		if res.Limit != nil {
			lim = fmt.Sprintf(" (free-tier limit: %d products)", *res.Limit)
		}
		output.Errorf("%d product(s) skipped — plan limit reached%s. Upgrade to monitor more.", res.LimitSkipped, lim)
	}
	return nil
}

func stackScan(cmd *cobra.Command, _ []string) error {
	all, _ := cmd.Flags().GetBool("all")
	if mgr := scan.Manager(); mgr == "" {
		return errors.New("no supported package manager found (dpkg/rpm/apk)")
	}
	entries, err := scan.ScanOS(all)
	if err != nil {
		return err
	}
	host, _ := cmd.Flags().GetString("host")
	if host == "" {
		host, _ = os.Hostname()
	}
	for i := range entries {
		entries[i].Host = host
	}
	if len(entries) == 0 {
		output.Infof("No matching packages detected (try --all).")
		return nil
	}
	dryRun, _ := cmd.Flags().GetBool("dry-run")
	if dryRun {
		output.Infof("Detected %d package(s) on %s:", len(entries), host)
		printStackInputs(entries)
		return nil
	}
	c := requireAuth()
	res, err := c.BulkUpsertStack(entries)
	if err != nil {
		return err
	}
	output.Infof("Synced %d package(s) from %s into your stack (%d rejected).", res.Upserted, host, len(res.Rejected))
	return nil
}

func stackVulns(cmd *cobra.Command, _ []string) error {
	c := requireAuth()
	params := url.Values{}
	if v, _ := cmd.Flags().GetInt("limit"); v > 0 {
		params.Set("limit", fmt.Sprintf("%d", v))
	}
	if v, _ := cmd.Flags().GetBool("kev"); v {
		params.Set("kev", "true")
	}
	if v, _ := cmd.Flags().GetBool("has-exploit"); v {
		params.Set("has_exploit", "true")
	}
	res, err := c.StackVulns(params)
	if err != nil {
		return err
	}
	if flagJSON {
		return output.PrintJSON(res)
	}
	if res.EmptyStack {
		output.Infof("Your stack is empty. Add one: cvetools stack add <vendor>")
		return nil
	}
	if res.Count == 0 {
		output.Infof("Nothing exploitable in your stack right now.")
		return nil
	}
	rows := make([][]string, 0, len(res.Results))
	for _, v := range res.Results {
		rows = append(rows, []string{
			v.CVE, yesNo(v.InKEV), epssStr(v.EPSS), yesNo(v.HasExploit),
			dash(v.Priority), truncate(v.Title, 60),
		})
	}
	output.PrintTable([]string{"CVE", "KEV", "EPSS", "EXPLOIT", "PRIORITY", "TITLE"}, rows)
	output.Infof("\n%d shown · stack totals: %d matched, %d KEV, %d with exploit.",
		res.Count, res.Summary.Total, res.Summary.Kev, res.Summary.Exploit)
	return nil
}

// ── stack helpers ───────────────────────────────────────────

func printStackInputs(entries []api.StackEntryInput) {
	rows := make([][]string, 0, len(entries))
	for _, e := range entries {
		product := e.Product
		if product == "" {
			product = "(all)"
		}
		rows = append(rows, []string{e.Vendor, product, dash(e.Version), dash(e.Ecosystem)})
	}
	output.PrintTable([]string{"VENDOR", "PRODUCT", "VERSION", "ECOSYSTEM"}, rows)
}

func dash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "—"
}

// ordinalPercentile turns the API's 0..1 fraction into "97th", as the site does
// (ordinalPercentile in kevWindow.ts): EPSS rounds its top scores to 1.0, but no
// CVE sits above every CVE, so the highest is "99th".
func ordinalPercentile(p float64) string {
	n := int(max(0, min(99, math.Round(p*100))))
	suffix := "th"
	if n < 11 || n > 13 {
		switch n % 10 {
		case 1:
			suffix = "st"
		case 2:
			suffix = "nd"
		case 3:
			suffix = "rd"
		}
	}
	return fmt.Sprintf("%d%s", n, suffix)
}

func epssStr(v *float64) string {
	if v == nil {
		return "—"
	}
	return fmt.Sprintf("%.0f%%", *v*100)
}
