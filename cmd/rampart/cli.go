package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"rampart/internal/auth"
	"rampart/internal/config/apply"
	"rampart/internal/domain"
	"rampart/internal/graph"
	"rampart/internal/sbom"
	"rampart/internal/store"
	"rampart/internal/version"
)

// Version is the build version (set with -ldflags -X rampart/internal/version.Version).
var Version = version.Version

const (
	ExitSuccess     = 0
	ExitGateFailed  = 1
	ExitUsageError  = 2
	ExitServerError = 3
)

func handleCLI(args []string) (bool, error) {
	if len(args) == 0 {
		return false, nil
	}

	cmd := args[0]
	if cmd == "-v" || cmd == "--version" {
		return true, runVersion(args[1:], os.Stdout)
	}
	if cmd == "-h" || cmd == "--help" || cmd == "help" {
		printCLIHelp(os.Stdout)
		return true, nil
	}
	if strings.HasPrefix(cmd, "-") {
		return false, nil // Normal flag for target server runner
	}

	switch cmd {
	case "version":
		return true, runVersion(args[1:], os.Stdout)

	case "status":
		return true, runStatus(args[1:], os.Stdout)

	case "whoami":
		return true, runWhoami(args[1:], os.Stdout)

	case "logout":
		return true, runLogout(args[1:], os.Stdout)

	case "auth":
		return true, runAuth(args[1:], os.Stdout)

	case "login":
		return true, runLogin(args[1:])

	case "upload":
		return true, runUpload(args[1:])

	case "sbom":
		return true, runSBOM(args[1:])

	case "gate":
		return true, runGate(args[1:])

	case "findings":
		return true, runFindings(args[1:], os.Stdout)

	case "mcp":
		return true, runMCP(args[1:])

	case "vex":
		return true, runVEX(args[1:], os.Stdout)

	case "apply":
		return true, runApply(args[1:])

	case "migrate":
		return true, runMigrate(args[1:])

	case "maintenance":
		return true, runMaintenance(args[1:])

	case "admin":
		return true, runAdmin(args[1:], os.Stdin)

	default:
		return false, fmt.Errorf("unknown command %q", cmd)
	}
}

func runLogin(args []string) error {
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	server := fs.String("server", "", "Rampart server URL")
	token := fs.String("token", "", "API token for authentication")

	if err := fs.Parse(args); err != nil {
		return err
	}

	targetServer := resolveServer(*server)

	if *token != "" {
		return saveCredentials(targetServer, *token)
	}

	// RFC 8628 Device Authorization Flow (Phase 2, D8, D54)
	return runDeviceLogin(targetServer)
}

func saveCredentials(server, token string) error {
	homeDir, err := os.UserHomeDir()
	if err != nil {
		return fmt.Errorf("login: failed to locate home directory: %w", err)
	}
	cfgDir := filepath.Join(homeDir, ".rampart")
	if err := os.MkdirAll(cfgDir, 0700); err != nil {
		return fmt.Errorf("login: failed to create config directory: %w", err)
	}
	if err := os.Chmod(cfgDir, 0700); err != nil {
		return fmt.Errorf("login: failed to secure config directory: %w", err)
	}
	cfgPath := filepath.Join(cfgDir, "credentials.json")

	creds := map[string]string{
		"server": server,
		"token":  token,
	}
	data, err := json.MarshalIndent(creds, "", "  ")
	if err != nil {
		return fmt.Errorf("login: failed to encode credentials: %w", err)
	}
	tmp, err := os.CreateTemp(cfgDir, "credentials-*.tmp")
	if err != nil {
		return fmt.Errorf("login: failed to write credentials: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("login: failed to secure credentials file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("login: failed to write credentials: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("login: failed to close credentials file: %w", err)
	}
	if err := os.Rename(tmpPath, cfgPath); err != nil {
		return fmt.Errorf("login: failed to save credentials: %w", err)
	}
	cleanup = false

	fmt.Printf("Successfully logged into Rampart server at %s\n", server)
	return nil
}

func runDeviceLogin(server string) error {
	client := &http.Client{Timeout: 10 * time.Second}
	codeURL := strings.TrimRight(server, "/") + "/auth/device/code"

	reqBody, _ := json.Marshal(map[string]string{
		"client_id": "rampart-cli",
		"scope":     "ingest read triage admin",
	})
	resp, err := client.Post(codeURL, "application/json", bytes.NewReader(reqBody))
	if err != nil {
		return fmt.Errorf("device login: failed to request code: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("device login failed (%d): %s", resp.StatusCode, string(b))
	}

	var codeResp struct {
		DeviceCode              string `json:"device_code"`
		UserCode                string `json:"user_code"`
		VerificationURI         string `json:"verification_uri"`
		VerificationURIComplete string `json:"verification_uri_complete"`
		ExpiresIn               int    `json:"expires_in"`
		Interval                int    `json:"interval"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&codeResp); err != nil {
		return fmt.Errorf("device login: failed to decode code response: %w", err)
	}

	interval := codeResp.Interval
	if interval <= 0 {
		interval = 2
	}
	expiresIn := codeResp.ExpiresIn
	if expiresIn <= 0 {
		expiresIn = 900
	}

	fmt.Printf("\nTo log in to Rampart, visit:\n  %s\n", codeResp.VerificationURIComplete)
	fmt.Printf("Or visit %s and enter code: %s\n\n", codeResp.VerificationURI, codeResp.UserCode)
	fmt.Println("Waiting for authorization...")

	tokenURL := strings.TrimRight(server, "/") + "/auth/device/token"
	deadline := time.Now().Add(time.Duration(expiresIn) * time.Second)

	for time.Now().Before(deadline) {
		time.Sleep(time.Duration(interval) * time.Second)

		form := url.Values{
			"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
			"device_code": {codeResp.DeviceCode},
			"client_id":   {"rampart-cli"},
		}
		tresp, err := client.PostForm(tokenURL, form)
		if err != nil {
			continue
		}

		bodyBytes, _ := io.ReadAll(tresp.Body)
		_ = tresp.Body.Close()

		if tresp.StatusCode == http.StatusOK {
			var tokenResp struct {
				AccessToken string `json:"access_token"`
				TokenType   string `json:"token_type"`
			}
			if err := json.Unmarshal(bodyBytes, &tokenResp); err != nil {
				return fmt.Errorf("device login: failed to parse token: %w", err)
			}
			return saveCredentials(server, tokenResp.AccessToken)
		}

		var errResp struct {
			Error            string `json:"error"`
			ErrorDescription string `json:"error_description"`
		}
		_ = json.Unmarshal(bodyBytes, &errResp)

		switch errResp.Error {
		case "authorization_pending":
			continue
		case "slow_down":
			interval += 2
			continue
		case "access_denied":
			return errors.New("device login: authorization denied by user")
		case "expired_token":
			return errors.New("device login: authorization expired")
		default:
			return fmt.Errorf("device login error: %s (%s)", errResp.Error, errResp.ErrorDescription)
		}
	}

	return errors.New("device login: timed out waiting for authorization")
}

func runUpload(args []string) error {
	fs := flag.NewFlagSet("upload", flag.ContinueOnError)
	server := fs.String("server", "", "Rampart server URL")
	source := fs.String("source", "", "Scan source ID")
	ci := detectCI()
	track := fs.String("track", "", "Track or branch (default: the CI branch, else main)")
	branch := fs.String("branch", "", "Branch or ref; a pull request ref makes the run ephemeral (D10)")
	commit := fs.String("commit", ci.Commit, "Commit the report is for (default: from the CI environment)")
	repository := fs.String("repository", ci.Repository, "Repository, for example github.com/acme/shop")
	imageRef := fs.String("image-ref", "", "Container image reference")
	imageDigest := fs.String("image-digest", "", "Container image digest")
	hostname := fs.String("hostname", "", "The machine the report is about, for a scan of a host; not with a repository, ref, commit or image")
	environment := fs.String("environment", "", "Environment, for example production")
	scanner := fs.String("scanner", "", "Scanner name when the report does not say")
	format := fs.String("format", "", "Parser name (alias of --parser)")
	parser := fs.String("parser", "", "Parser that reads the report; the server lists the available names when it does not know the one given")
	detect := fs.Bool("detect", false, "Let the server pick the parser from the content, instead of naming it with --parser")
	app := fs.String("app", "", "Application slug or name")
	application := fs.String("application", "", "Application slug or name (alias for --app)")
	_ = fs.Bool("require-parser", false, "Deprecated and ignored: naming the parser is always required, unless --detect is given")
	buildID := fs.String("build-id", ci.BuildID, "Build id")
	pipelineURL := fs.String("pipeline-url", ci.PipelineURL, "Pipeline URL")
	token := fs.String("token", "", "API token")

	files, err := parseFlexibleFlags(fs, args)
	if err != nil {
		return err
	}

	if len(files) < 1 {
		return fmt.Errorf("usage: rampart upload <file> [--parser <name>] [--app <name>] [--source <id>] [--server <url>]")
	}

	chosenParser, err := chooseParser(firstNonEmptyCLI(*parser, *format), *detect)
	if err != nil {
		return err
	}
	chosenApp := firstNonEmptyCLI(*app, *application)
	if *hostname != "" {
		// What the CI environment says about its repository is not about the machine; what the caller wrote is refused.
		if named := flagsGiven(fs, "repository", "branch", "track", "commit", "image-ref", "image-digest"); named != "" {
			return fmt.Errorf("--hostname cannot be used with --%s: a report is about a machine, or about a repository or an image", named)
		}
		*repository, *commit = "", ""
	}

	filePath := files[0]
	fileData, err := os.ReadFile(filePath)
	if err != nil {
		return fmt.Errorf("failed to read report file: %w", err)
	}

	var b bytes.Buffer
	w := multipart.NewWriter(&b)
	if *source != "" {
		_ = w.WriteField("source", *source)
	}
	if *hostname == "" {
		_ = w.WriteField("branch", firstNonEmptyCLI(*branch, *track, ci.Ref, "main"))
	}
	for k, v := range map[string]string{
		"commit": *commit, "repository": *repository, "imageRef": *imageRef, "imageDigest": *imageDigest, "hostname": *hostname,
		"environment": *environment, "scanner": *scanner, "format": chosenParser, "parser": chosenParser,
		"application": chosenApp, "app": chosenApp,
		"buildId": *buildID, "pipelineUrl": *pipelineURL,
	} {
		if v != "" {
			_ = w.WriteField(k, v)
		}
	}

	part, err := w.CreateFormFile("file", filepath.Base(filePath))
	if err != nil {
		return err
	}
	if _, err := part.Write(fileData); err != nil {
		return err
	}
	_ = w.Close()

	targetServer := resolveServer(*server)
	uploadURL := strings.TrimRight(targetServer, "/") + "/ingest/v1/reports"
	req, err := http.NewRequest("POST", uploadURL, &b)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", w.FormDataContentType())
	if tok := resolveToken(*token); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}

	client := &http.Client{Timeout: 60 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("upload failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode >= 400 {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("server error (%d): %s", resp.StatusCode, string(body))
	}

	var res struct {
		IngestRunID string `json:"ingestRunId"`
		Status      string `json:"status"`
		Staged      int    `json:"staged"`
		Created     int    `json:"created"`
		Updated     int    `json:"updated"`
		Closed      int    `json:"closed"`
		Parser      string `json:"parser"`
		Detected    bool   `json:"detected"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&res)

	fmt.Printf("Report uploaded successfully!\n  Run ID:  %s\n  Status:  %s\n", res.IngestRunID, res.Status)
	printParser(res.Parser, res.Detected)
	fmt.Printf("  Staged:  %d\n  Created: %d\n  Updated: %d\n  Closed:  %d\n", res.Staged, res.Created, res.Updated, res.Closed)
	if res.Status == "stale" {
		return fmt.Errorf("upload was marked stale (older than the latest applied scan for this scope)")
	}
	return nil
}

// flagsGiven returns the first of names the caller wrote on the command line, or "".
func flagsGiven(fs *flag.FlagSet, names ...string) string {
	given := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	for _, n := range names {
		if given[n] {
			return n
		}
	}
	return ""
}

// chooseParser is the one rule for the parser of an upload: the caller names it, or says --detect and lets the server
// pick it from the content. The CLI never guesses: it holds no list of formats, so a parser an operator adds to the
// server works with no change here.
func chooseParser(named string, detect bool) (string, error) {
	switch {
	case named != "" && detect:
		return "", errors.New("use --parser <name> or --detect, not both")
	case named == "" && !detect:
		return "", errors.New("missing required flag: --parser <name>. Name the parser that reads this file (the server lists the names it knows when one is wrong), or pass --detect to let the server choose from the content")
	}
	return named, nil
}

// printParser says which parser read the document, and when the server chose it.
func printParser(name string, detected bool) {
	switch {
	case name == "":
	case detected:
		fmt.Printf("  Parser:  %s (detected by the server; name it with --parser to make the run repeatable)\n", name)
	default:
		fmt.Printf("  Parser:  %s\n", name)
	}
}

func runSBOM(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: rampart sbom <upload|graph|path> [args...]")
	}

	sub := args[0]
	switch sub {
	case "upload":
		return runSBOMUpload(args[1:])
	case "graph":
		return runSBOMGraph(args[1:])
	case "path":
		return runSBOMPath(args[1:])
	default:
		return fmt.Errorf("unknown sbom subcommand %q, expected 'upload', 'graph', or 'path'", sub)
	}
}

func runSBOMUpload(args []string) error {
	fs := flag.NewFlagSet("sbom upload", flag.ContinueOnError)
	hostname := fs.String("hostname", "", "The machine the SBOM lists the packages of, for an SBOM of a host")
	server := fs.String("server", "", "Rampart server URL")
	source := fs.String("source", "", "Scan source ID")
	app := fs.String("app", "", "Application slug or name")
	application := fs.String("application", "", "Application slug or name (alias for --app)")
	token := fs.String("token", "", "API token")
	parser := fs.String("parser", "", "SBOM parser that reads the file, for example cyclonedx, spdx or syft")
	format := fs.String("format", "", "SBOM parser name (alias of --parser)")
	detect := fs.Bool("detect", false, "Let the server pick the parser from the content, instead of naming it with --parser")

	files, err := parseFlexibleFlags(fs, args)
	if err != nil {
		return err
	}

	if len(files) < 1 {
		return fmt.Errorf("usage: rampart sbom upload <file> --parser <name> [--app <name>]")
	}
	chosenParser, err := chooseParser(firstNonEmptyCLI(*parser, *format), *detect)
	if err != nil {
		return err
	}

	filePath := files[0]
	data, err := os.ReadFile(filePath)
	if err != nil {
		return fmt.Errorf("failed to read SBOM file: %w", err)
	}

	targetServer := resolveServer(*server)
	reqURL := strings.TrimRight(targetServer, "/") + "/ingest/v1/sbom"
	params := url.Values{}
	if chosenParser != "" {
		params.Set("parser", chosenParser)
	}
	if *source != "" {
		params.Set("source", *source)
	}
	if chosenApp := firstNonEmptyCLI(*app, *application); chosenApp != "" {
		params.Set("application", chosenApp)
	}
	if *hostname != "" {
		params.Set("hostname", *hostname)
	}
	if encoded := params.Encode(); encoded != "" {
		reqURL += "?" + encoded
	}

	req, err := http.NewRequest("POST", reqURL, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	if tok := resolveToken(*token); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}

	client := &http.Client{Timeout: 60 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("sbom upload failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode >= 400 {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("server error (%d): %s", resp.StatusCode, string(body))
	}

	var res struct {
		IngestRunID    string `json:"ingestRunId"`
		Status         string `json:"status"`
		ComponentCount int    `json:"componentCount"`
		Created        int    `json:"created"`
		Parser         string `json:"parser"`
		Detected       bool   `json:"detected"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&res)

	// An SBOM reader fills the inventory; it creates no findings unless the parser is set to extract them.
	fmt.Printf("SBOM uploaded successfully!\n  Run ID:     %s\n  Components: %d\n", res.IngestRunID, res.ComponentCount)
	if res.Created > 0 {
		fmt.Printf("  Findings:   %d\n", res.Created)
	}
	printParser(res.Parser, res.Detected)
	if res.Status == "stale" {
		return fmt.Errorf("sbom upload was marked stale (older than the latest applied scan for this scope)")
	}
	return nil
}

func runSBOMGraph(args []string) error {
	fs := flag.NewFlagSet("sbom graph", flag.ContinueOnError)
	viewFormat := fs.String("format", "all", "What to print: tree, mermaid, or all")
	parser := fs.String("parser", "", "SBOM reader for the file, for example cyclonedx or spdx")

	files, err := parseFlexibleFlags(fs, args)
	if err != nil {
		return err
	}
	if len(files) < 1 || *parser == "" {
		return fmt.Errorf("usage: rampart sbom graph <file> --parser <name> [--format <tree|mermaid|all>]")
	}

	sbom, comps, g, err := parseLocalSBOM(files[0], *parser)
	if err != nil {
		return err
	}

	// The counts come from the same code as the graph of the web UI, so the two always agree.
	view := graph.BuildView(comps, sbom.Dependencies, sbom.RootComponent, nil)
	fmt.Printf("=== SBOM Dependency Graph ===\n")
	fmt.Printf("Format:               %s (version %s)\n", sbom.Format, sbom.SpecVersion)
	fmt.Printf("Root Component:       %s\n", view.Root)
	fmt.Printf("Total Components:     %d\n", len(view.Nodes))
	if !view.HasDependencies {
		fmt.Printf("Dependencies:         none stated: this SBOM is an inventory, the document does not say what depends on what\n")
		return nil
	}
	fmt.Printf("Direct Dependencies:  %d\n", view.Direct)
	fmt.Printf("Transitive Deps:      %d\n", view.Transitive)
	if view.Unreachable > 0 {
		fmt.Printf("Not reached by root:  %d\n", view.Unreachable)
	}
	fmt.Printf("Total Edges:          %d\n\n", len(view.Edges))

	if *viewFormat == "all" || *viewFormat == "tree" {
		fmt.Printf("--- Hierarchy Tree ---\n")
		fmt.Println(g.RenderTextTree())
	}

	if *viewFormat == "all" || *viewFormat == "mermaid" {
		fmt.Printf("--- Mermaid Flowchart ---\n")
		fmt.Println(g.RenderMermaid())
	}

	return nil
}

func runSBOMPath(args []string) error {
	fs := flag.NewFlagSet("sbom path", flag.ContinueOnError)
	target := fs.String("target", "", "Target component identifier (PURL or Name)")
	parser := fs.String("parser", "", "SBOM reader for the file, for example cyclonedx or spdx")

	files, err := parseFlexibleFlags(fs, args)
	if err != nil {
		return err
	}
	if len(files) < 1 || *target == "" || *parser == "" {
		return fmt.Errorf("usage: rampart sbom path <file> --parser <name> --target <purl-or-name>")
	}

	_, _, g, err := parseLocalSBOM(files[0], *parser)
	if err != nil {
		return err
	}

	path := g.FindShortestPath(*target)
	if path == nil {
		return fmt.Errorf("no path found to %q from root %q", *target, g.RootRef)
	}

	fmt.Printf("Path from root [%s] to [%s] (depth %d):\n", g.RootRef, *target, len(path)-1)
	for i, node := range path {
		indent := strings.Repeat("  ", i)
		if i == 0 {
			fmt.Printf("%s└─ (root) %s\n", indent, node)
		} else if i == len(path)-1 {
			fmt.Printf("%s└─ (target) %s\n", indent, node)
		} else {
			fmt.Printf("%s└─ %s\n", indent, node)
		}
	}

	return nil
}

// parseLocalSBOM reads an SBOM file with the reader the caller names. The CLI does not guess the format: it holds no
// list of them, and a reader refuses a document that is not in its format (docs/34 C1), so a wrong name is an error
// that says so. The reader is a module the CLI can find (RAMPART_WASM_DIR); a parser that exists only on the server is
// not available here.
func parseLocalSBOM(filePath, parser string) (*domain.SBOM, []domain.SBOMComponent, *graph.DependencyGraph, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to read SBOM file: %w", err)
	}
	sbomDoc, comps, edges, err := sbom.ParseSBOMStream(context.Background(), parser, bytes.NewReader(data))
	if err != nil {
		if errors.Is(err, sbom.ErrNoModule) {
			return nil, nil, nil, fmt.Errorf("this CLI has no reader named %q (readers are loaded from RAMPART_WASM_DIR); to read it on the server, use 'rampart sbom upload --parser %s'", parser, parser)
		}
		return nil, nil, nil, fmt.Errorf("reading %s as %s: %w", filePath, parser, err)
	}

	// The tree and the paths are drawn from the same view as the web UI, edges inferred for a root with no entry included.
	rootRef := ""
	if sbomDoc != nil {
		rootRef = sbomDoc.RootComponent
	}
	view := graph.BuildView(comps, edges, rootRef, nil)
	viewEdges := make([]domain.DependencyEdge, 0, len(view.Edges))
	for _, e := range view.Edges {
		viewEdges = append(viewEdges, domain.DependencyEdge{FromRef: e.From, ToRef: e.To})
	}
	depGraph := graph.NewDependencyGraph(comps, viewEdges, view.Root)
	depGraph.MarkDirectDependencies()

	return sbomDoc, comps, depGraph, nil
}

func runApply(args []string) error {
	fs := flag.NewFlagSet("apply", flag.ContinueOnError)
	file := fs.String("f", "", "Path to YAML resource manifest")
	dbURL := fs.String("db-url", "", "PostgreSQL URL of rampart_system to apply resources directly into (default: RAMPART_DATABASE_SYSTEM_URL)")
	dryRun := fs.Bool("dry-run", false, "Validate resources in memory without connecting to PostgreSQL")

	if err := fs.Parse(args); err != nil {
		return err
	}

	if *file == "" {
		return fmt.Errorf("apply: -f <file> is required")
	}

	data, err := os.ReadFile(*file)
	if err != nil {
		return fmt.Errorf("failed to read manifest file: %w", err)
	}

	var configStore apply.ConfigStore
	// Configuration is written as rampart_system, as the operator writes it (D4): the application role may not
	// write policy rows (D41) or the recompute flag a changed application sets (D55).
	targetDB := *dbURL
	if targetDB == "" {
		targetDB = os.Getenv("RAMPART_DATABASE_SYSTEM_URL")
	}

	if *dryRun {
		configStore = apply.NewMemoryConfigStore()
	} else if targetDB != "" {
		pg, err := store.ConnectPostgres(context.Background(), targetDB)
		if err != nil {
			return fmt.Errorf("apply: database connection failed: %w", err)
		}
		defer pg.Close()
		configStore = pg
	} else {
		return fmt.Errorf("apply: system database URL is required (set --db-url or RAMPART_DATABASE_SYSTEM_URL, or use --dry-run)")
	}

	applier := apply.NewApplier(configStore)
	results, err := applier.ApplyMultiDocument(context.Background(), data)
	if err != nil {
		return fmt.Errorf("apply error: %w", err)
	}

	for _, resultMsg := range results {
		if *dryRun {
			fmt.Printf("Dry run valid (nothing written): %s\n", resultMsg)
		} else {
			fmt.Printf("Applied configuration successfully: %s\n", resultMsg)
		}
	}
	return nil
}

func runMigrate(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("migrate: subcommand required: 'up' or 'wait'")
	}

	subcmd := args[0]
	switch subcmd {
	case "up":
		fs := flag.NewFlagSet("migrate up", flag.ContinueOnError)
		directURL := fs.String("direct-url", "", "PostgreSQL direct connection URL (rampart_owner)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}

		connURL := *directURL
		if connURL == "" {
			connURL = os.Getenv("RAMPART_DATABASE_MIGRATE_URL") // rampart_owner (D4, D30)
		}
		if connURL == "" {
			connURL = os.Getenv("RAMPART_DATABASE_DIRECT_URL")
		}
		if connURL == "" {
			connURL = os.Getenv("DATABASE_DIRECT_URL")
		}
		if connURL == "" {
			connURL = os.Getenv("RAMPART_DATABASE_URL")
		}
		if connURL == "" {
			connURL = os.Getenv("DATABASE_URL")
		}
		if connURL == "" {
			return fmt.Errorf("migrate up: direct PostgreSQL URL is required (via --direct-url or RAMPART_DATABASE_DIRECT_URL)")
		}

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()

		if err := store.MigrateUp(ctx, connURL); err != nil {
			return fmt.Errorf("migrate up failed: %w", err)
		}
		fmt.Println("Database schema migrations, River tables, and monthly partitions applied successfully.")
		return nil

	case "wait":
		fs := flag.NewFlagSet("migrate wait", flag.ContinueOnError)
		dbURL := fs.String("db-url", "", "PostgreSQL connection URL to poll")
		minVer := fs.Int64("min-version", 1, "Minimum schema version required")
		timeout := fs.Duration("timeout", 60*time.Second, "Timeout waiting for migrations")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}

		connURL := *dbURL
		if connURL == "" {
			connURL = os.Getenv("RAMPART_DATABASE_URL")
		}
		if connURL == "" {
			connURL = os.Getenv("DATABASE_URL")
		}
		if connURL == "" {
			connURL = os.Getenv("RAMPART_DATABASE_DIRECT_URL")
		}
		if connURL == "" {
			return fmt.Errorf("migrate wait: database URL is required (via --db-url or RAMPART_DATABASE_URL)")
		}

		ctx, cancel := context.WithTimeout(context.Background(), *timeout+5*time.Second)
		defer cancel()

		if err := store.MigrateWait(ctx, connURL, *minVer, *timeout); err != nil {
			return fmt.Errorf("migrate wait failed: %w", err)
		}
		fmt.Printf("Database schema version >= %d is ready.\n", *minVer)
		return nil

	default:
		return fmt.Errorf("migrate: unknown subcommand %q (valid: up, wait)", subcmd)
	}
}

func runGate(args []string) error {
	fs := flag.NewFlagSet("gate", flag.ContinueOnError)
	ci := detectCI()
	server := fs.String("server", "", "Rampart server URL")
	source := fs.String("source", "", "Scan source (default: the tenant's default source)")
	token := fs.String("token", "", "API token")
	commit := fs.String("commit", ci.Commit, "Commit whose runs the gate evaluates (default: from the CI environment)")
	imageDigest := fs.String("image-digest", "", "Image digest whose runs the gate evaluates")
	expect := fs.String("expect", "", "What the pipeline uploads, comma separated, for example semgrep,trivy,sbom")
	wait := fs.Bool("wait", true, "Wait for the declared runs to finish")
	timeout := fs.Duration("timeout", 5*time.Minute, "How long to wait (at most 30m)")
	failOn := fs.String("fail-on", "critical", "A new or reactivated finding at this severity or above fails the gate: critical | high | medium | low")

	if _, err := parseFlexibleFlags(fs, args); err != nil {
		return err
	}
	if *commit == "" && *imageDigest == "" {
		return fmt.Errorf("--commit or --image-digest is required (it is how the gate finds the runs of this build)")
	}
	var want []string
	for _, e := range strings.Split(*expect, ",") {
		if e = strings.TrimSpace(e); e != "" {
			want = append(want, e)
		}
	}
	if len(want) == 0 {
		return fmt.Errorf("--expect is required: declare what the pipeline uploads, for example --expect semgrep,trivy")
	}

	targetServer := resolveServer(*server)

	body, _ := json.Marshal(map[string]any{
		"source": *source, "context": map[string]string{"commit": *commit, "imageDigest": *imageDigest},
		"expect": want, "wait": *wait, "timeoutSeconds": int(timeout.Seconds()), "failOn": *failOn,
	})
	req, err := http.NewRequest("POST", strings.TrimRight(targetServer, "/")+"/api/v1/gate", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if tok := resolveToken(*token); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := (&http.Client{Timeout: *timeout + 30*time.Second}).Do(req)
	if err != nil {
		return fmt.Errorf("gate request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 400 {
		b, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("server error (%d): %s", resp.StatusCode, string(b))
	}
	var res struct {
		Pass    bool     `json:"pass"`
		Reasons []string `json:"reasons"`
		Summary struct {
			New, Fixed, Existing int
		} `json:"summary"`
		Blocking []struct {
			Severity string `json:"severity"`
			Title    string `json:"title"`
			Key      string `json:"key"`
			Path     string `json:"path"`
			Reason   string `json:"reason"`
		} `json:"blocking"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
		return fmt.Errorf("failed to decode the gate response: %w", err)
	}
	fmt.Printf("new %d, fixed %d, existing %d\n", res.Summary.New, res.Summary.Fixed, res.Summary.Existing)
	for _, b := range res.Blocking {
		line := fmt.Sprintf("  - [%s] %s %s", strings.ToUpper(b.Severity), firstNonEmptyCLI(b.Title, b.Key), b.Path)
		if b.Reason != "" {
			line += ": " + b.Reason
		}
		fmt.Println(line)
	}
	if !res.Pass {
		fmt.Printf("Gate FAILED: %s\n", strings.Join(res.Reasons, "; "))
		return fmt.Errorf("gate failed")
	}
	fmt.Printf("Gate PASSED: %s\n", strings.Join(res.Reasons, "; "))
	return nil
}

// ciInfo is what the CI system already knows about the build.
type ciInfo struct{ Commit, Ref, Repository, BuildID, PipelineURL string }

// detectCI reads GitHub Actions and GitLab CI variables, so a pipeline step needs no flags for them. A pull
// request ref is passed through, which makes the run ephemeral (D10).
func detectCI() ciInfo {
	env := os.Getenv
	switch {
	case env("GITHUB_ACTIONS") == "true":
		ref := env("GITHUB_REF_NAME")
		if strings.HasPrefix(env("GITHUB_REF"), "refs/pull/") {
			ref = env("GITHUB_REF")
		}
		url := ""
		if env("GITHUB_REPOSITORY") != "" && env("GITHUB_RUN_ID") != "" {
			url = env("GITHUB_SERVER_URL") + "/" + env("GITHUB_REPOSITORY") + "/actions/runs/" + env("GITHUB_RUN_ID")
		}
		return ciInfo{env("GITHUB_SHA"), ref, "github.com/" + env("GITHUB_REPOSITORY"), env("GITHUB_RUN_ID"), url}
	case env("GITLAB_CI") == "true":
		ref := env("CI_COMMIT_REF_NAME")
		if env("CI_MERGE_REQUEST_IID") != "" {
			ref = "merge-requests/" + env("CI_MERGE_REQUEST_IID")
		}
		return ciInfo{env("CI_COMMIT_SHA"), ref, strings.TrimPrefix(strings.TrimPrefix(env("CI_PROJECT_URL"), "https://"), "http://"), env("CI_PIPELINE_ID"), env("CI_PIPELINE_URL")}
	}
	return ciInfo{}
}

func firstNonEmptyCLI(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// parseFlexibleFlags separates positional arguments from flags so flags can be passed anywhere.
func parseFlexibleFlags(fs *flag.FlagSet, args []string) ([]string, error) {
	var flagArgs []string
	var positional []string

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if strings.HasPrefix(arg, "-") {
			flagArgs = append(flagArgs, arg)
			if !strings.Contains(arg, "=") {
				flagName := strings.TrimLeft(arg, "-")
				fl := fs.Lookup(flagName)
				if fl != nil {
					if bf, ok := fl.Value.(interface{ IsBoolFlag() bool }); !ok || !bf.IsBoolFlag() {
						if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
							i++
							flagArgs = append(flagArgs, args[i])
						}
					}
				}
			}
		} else {
			positional = append(positional, arg)
		}
	}

	if err := fs.Parse(flagArgs); err != nil {
		return nil, err
	}
	return positional, nil
}

func resolveToken(explicit string) string {
	tok, _ := resolveTokenWithSource(explicit)
	return tok
}

func resolveServer(explicit string) string {
	srv, _ := resolveServerWithSource(explicit)
	return srv
}

func runFindings(args []string, out io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: rampart findings <list|set-state> [flags]")
	}
	sub := args[0]
	switch sub {
	case "list":
		return runFindingsList(args[1:], out)
	case "set-state":
		return runFindingsSetState(args[1:], out)
	default:
		return fmt.Errorf("unknown findings subcommand %q, expected 'list' or 'set-state'", sub)
	}
}

func runFindingsList(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("findings list", flag.ContinueOnError)
	server := fs.String("server", "", "Rampart server URL")
	token := fs.String("token", "", "API token")
	q := fs.String("q", "", "Query filter (e.g. 'severity:critical state:open app:payments-api')")
	limit := fs.Int("limit", 50, "Limit number of findings")
	output := fs.String("o", "table", "Output format: table or json")

	if _, err := parseFlexibleFlags(fs, args); err != nil {
		return err
	}

	targetServer := resolveServer(*server)
	tok := resolveToken(*token)

	apiURL := strings.TrimRight(targetServer, "/") + "/api/v1/findings"
	params := url.Values{}
	if *q != "" {
		params.Set("q", *q)
	}
	if *limit > 0 {
		params.Set("limit", strconv.Itoa(*limit))
	}
	if len(params) > 0 {
		apiURL += "?" + params.Encode()
	}

	req, err := http.NewRequest("GET", apiURL, nil)
	if err != nil {
		return err
	}
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}

	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("findings list request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode >= 400 {
		b, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("server error (%d): %s", resp.StatusCode, string(b))
	}

	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("reading response: %w", err)
	}

	if *output == "json" {
		var pretty bytes.Buffer
		if err := json.Indent(&pretty, bodyBytes, "", "  "); err == nil {
			_, _ = out.Write(pretty.Bytes())
			_, _ = out.Write([]byte("\n"))
		} else {
			_, _ = out.Write(bodyBytes)
			_, _ = out.Write([]byte("\n"))
		}
		return nil
	}

	var listResp struct {
		Items []struct {
			Finding struct {
				ID              string `json:"id"`
				RuleID          string `json:"rule_id"`
				Severity        string `json:"severity"`
				State           string `json:"state"`
				Title           string `json:"title"`
				ApplicationName string `json:"application_name"`
			} `json:"finding"`
			Risk struct {
				Score int    `json:"score"`
				Band  string `json:"band"`
			} `json:"risk"`
		} `json:"items"`
		Total int `json:"total"`
	}

	if err := json.Unmarshal(bodyBytes, &listResp); err != nil {
		return fmt.Errorf("decoding findings list: %w", err)
	}

	if len(listResp.Items) == 0 {
		_, _ = fmt.Fprintln(out, "No findings found.")
		return nil
	}

	w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "ID\tSEVERITY\tBAND\tSTATE\tTITLE\tAPPLICATION")
	for _, it := range listResp.Items {
		f := it.Finding
		id := f.ID
		if len(id) > 8 {
			id = id[:8]
		}
		band := it.Risk.Band
		if band == "" {
			band = f.Severity
		}
		title := f.Title
		if len(title) > 40 {
			title = title[:37] + "..."
		}
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n",
			id,
			strings.ToUpper(f.Severity),
			strings.ToUpper(band),
			f.State,
			title,
			f.ApplicationName,
		)
	}
	_ = w.Flush()
	return nil
}

func runFindingsSetState(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("findings set-state", flag.ContinueOnError)
	server := fs.String("server", "", "Rampart server URL")
	token := fs.String("token", "", "API token")
	justification := fs.String("justification", "", "Triage justification (e.g. vulnerable_code_not_in_execute_path)")
	impact := fs.String("impact", "", "Impact statement")
	note := fs.String("note", "", "Triage note")
	owner := fs.String("owner", "", "Assignee email")
	severity := fs.String("severity", "", "Override severity")

	positional, err := parseFlexibleFlags(fs, args)
	if err != nil {
		return err
	}

	if len(positional) < 2 {
		return fmt.Errorf("usage: rampart findings set-state <id> <state> [--justification <text>] [--impact <text>] [--note <text>]")
	}

	id := positional[0]
	state := positional[1]

	targetServer := resolveServer(*server)
	tok := resolveToken(*token)

	patchBody := map[string]any{
		"state": state,
	}
	if *justification != "" {
		patchBody["justification"] = *justification
	}
	if *impact != "" {
		patchBody["impactStatement"] = *impact
	}
	if *note != "" {
		patchBody["note"] = *note
	}
	if *owner != "" {
		patchBody["owner"] = *owner
	}
	if *severity != "" {
		patchBody["severity"] = *severity
	}

	data, _ := json.Marshal(patchBody)
	apiURL := fmt.Sprintf("%s/api/v1/findings/%s", strings.TrimRight(targetServer, "/"), id)

	req, err := http.NewRequest("PATCH", apiURL, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}

	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("set-state request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode >= 400 {
		b, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("server error (%d): %s", resp.StatusCode, string(b))
	}

	_, _ = fmt.Fprintf(out, "Finding %s state updated to %q\n", id, state)
	return nil
}

// runAdmin implements `rampart admin set-password`: recovery for the break-glass local administrator
// (D3). It talks to the database directly as rampart_system, so it works when nobody can sign in. The
// new password is read from a file or from standard input, never from the command line (argv shows up
// in process listings and shell history).
func runAdmin(args []string, stdin io.Reader) error {
	if len(args) > 0 && args[0] == "approve-domain" {
		return runApproveDomain(args[1:])
	}
	if len(args) == 0 || args[0] != "set-password" {
		return fmt.Errorf("admin: subcommand required: 'set-password' or 'approve-domain'")
	}
	fs := flag.NewFlagSet("admin set-password", flag.ContinueOnError)
	tenantSlug := fs.String("tenant", "default", "tenant slug")
	username := fs.String("username", "admin", "local administrator username")
	pwFile := fs.String("password-file", "", "file holding the new password (default: read standard input)")
	dbURL := fs.String("db-system-url", "", "PostgreSQL URL of rampart_system (default: $RAMPART_DATABASE_SYSTEM_URL)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	conn := *dbURL
	if conn == "" {
		conn = os.Getenv("RAMPART_DATABASE_SYSTEM_URL")
	}
	if conn == "" {
		return fmt.Errorf("admin set-password: the rampart_system database URL is required (--db-system-url or RAMPART_DATABASE_SYSTEM_URL)")
	}

	var raw []byte
	var err error
	if *pwFile != "" {
		raw, err = os.ReadFile(*pwFile)
	} else {
		raw, err = io.ReadAll(io.LimitReader(stdin, 4096))
	}
	if err != nil {
		return fmt.Errorf("admin set-password: reading the new password: %w", err)
	}
	password := strings.TrimRight(string(raw), "\r\n")
	if len(password) < auth.MinPasswordLength {
		return auth.ErrWeakPassword
	}
	hash, err := auth.HashPassword(password)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	st, err := store.ConnectPostgres(ctx, conn)
	if err != nil {
		return fmt.Errorf("admin set-password: %w", err)
	}
	defer st.Close()
	tenant, err := st.GetTenantBySlug(ctx, *tenantSlug)
	if err != nil || tenant == nil {
		return fmt.Errorf("admin set-password: tenant %q not found", *tenantSlug)
	}
	if err := st.SetLocalAdminPassword(ctx, tenant.ID, *username, hash); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("admin set-password: there is no local administrator %q in tenant %q; start the server with auth.bootstrapAdmin.passwordFile first", *username, *tenantSlug)
		}
		return err
	}
	fmt.Printf("Password changed for %s in tenant %s. Its sessions were ended and any lock was cleared.\n", *username, *tenantSlug)
	return nil
}

// shown is a value that a tenant wrote, as one cell of a table on a terminal. Anything that could end the cell, move the cursor or look like
// the next column is put in quotes and written out.
func shown(v string) string {
	if q := strconv.Quote(v); v == "" || q != `"`+v+`"` || strings.Contains(v, " ") {
		return q
	}
	return v
}

// writeDomainApprovals lists the domains that tenants' own providers claim, with what is trusted to sign their people in. An approval from
// before D294 has to be given again, by somebody who has looked at that.
func writeDomainApprovals(w io.Writer, idps []domain.IdentityProvider) error {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "PROVIDER\tDOMAIN\tSTATE\tTRUSTS")
	for _, idp := range idps {
		if idp.TenantID == nil {
			continue // a platform admin wrote it: its domains need no approval
		}
		trusts := ""
		switch {
		case idp.Spec.OIDC != nil:
			trusts = shown(idp.Spec.OIDC.Issuer) + " (client " + shown(idp.Spec.OIDC.ClientID) + ")"
		case idp.Spec.SAML != nil && idp.Spec.SAML.MetadataURL != "":
			trusts = shown(idp.Spec.SAML.MetadataURL)
		case idp.Spec.SAML != nil:
			trusts = "SAML metadata in the resource"
		}
		again := idp.NeedsReapproval()
		for _, d := range idp.Spec.Login.EmailDomains {
			state := "waits for approval"
			if idp.IsDomainApproved(d) {
				state = "approved"
			} else if slices.ContainsFunc(again, func(a string) bool { return strings.EqualFold(a, strings.TrimPrefix(strings.TrimSpace(d), "@")) }) {
				state = "approve again: it was approved by an earlier version"
			}
			_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", shown(idp.Name), shown(d), state, trusts)
		}
	}
	return tw.Flush()
}

// runApproveDomain implements `rampart admin approve-domain`: a platform admin approves an email domain that a tenant's
// IdentityProvider claims in login.emailDomains (D27, D227). It is for an installation whose configuration comes from
// `rampart apply`; with the operator, the approval is in the resource's status, which the operator reads.
func runApproveDomain(args []string) error {
	fs := flag.NewFlagSet("admin approve-domain", flag.ContinueOnError)
	tenantSlug := fs.String("tenant", "default", "tenant slug")
	provider := fs.String("provider", "", "name of the tenant's IdentityProvider")
	name := fs.String("domain", "", "domain to approve, as login.emailDomains lists it")
	list := fs.Bool("list", false, "list the domains of the tenant's own providers and whether each is approved, and change nothing")
	dbURL := fs.String("db-system-url", "", "PostgreSQL URL of rampart_system (default: $RAMPART_DATABASE_SYSTEM_URL)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !*list && (*provider == "" || *name == "") {
		return errors.New("admin approve-domain: --provider and --domain are required")
	}
	conn := firstNonEmptyCLI(*dbURL, os.Getenv("RAMPART_DATABASE_SYSTEM_URL"))
	if conn == "" {
		return errors.New("admin approve-domain: the rampart_system database URL is required (--db-system-url or RAMPART_DATABASE_SYSTEM_URL)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	st, err := store.ConnectPostgres(ctx, conn)
	if err != nil {
		return fmt.Errorf("admin approve-domain: %w", err)
	}
	defer st.Close()
	tenant, err := st.GetTenantBySlug(ctx, *tenantSlug)
	if err != nil || tenant == nil {
		return fmt.Errorf("admin approve-domain: tenant %q not found", *tenantSlug)
	}
	if *list {
		idps, err := st.ListIdentityProviders(ctx, &tenant.ID)
		if err != nil {
			return fmt.Errorf("admin approve-domain: %w", err)
		}
		return writeDomainApprovals(os.Stdout, idps)
	}
	idp, err := st.GetIdentityProvider(ctx, &tenant.ID, *provider)
	switch {
	case err != nil:
		return fmt.Errorf("admin approve-domain: %w", err)
	case idp == nil || idp.TenantID == nil:
		return fmt.Errorf("admin approve-domain: tenant %q has no identity provider %q of its own", *tenantSlug, *provider)
	case idp.Status.ObservedGeneration > 0:
		return fmt.Errorf("admin approve-domain: the operator manages %q, and would undo this: set approved: true in the resource's status.domains (kubectl edit identityprovider %s --subresource=status, in its namespace)", *provider, *provider)
	}
	if err := st.ApproveDomainClaim(ctx, &tenant.ID, *provider, *name); err != nil {
		return fmt.Errorf("admin approve-domain: %w", err)
	}
	fmt.Printf("Approved %s for the identity provider %s of tenant %s.\n", *name, *provider, *tenantSlug)
	return nil
}
