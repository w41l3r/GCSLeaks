package main

import (
	"bufio"
	"bytes"
	"context"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

const gcsBase = "https://storage.googleapis.com"

// ── Types ─────────────────────────────────────────────────────────────────────

type PathResult struct {
	Path     string
	IsDir    bool
	IsObj    bool
	Denied   bool
	ObjCount int
}

type Result struct {
	Name         string
	Exists       bool
	Public       bool
	ReqPays      bool // Requester Pays — UserProjectMissing confirms existence
	ObjCount     int
	SampleKeys   []string
	PublicMsg    string
	Paths        []PathResult
	WriteAllowed bool
	WriteMsg     string
	AuthChecked  bool
	AuthOK       bool
	AuthObjects  []string
	AuthMsg      string
}

// ── Flags ─────────────────────────────────────────────────────────────────────

var (
	flagWordlist   = flag.String("w", "", "wordlist for bucket names (one per line)")
	flagPaths      = flag.String("paths", "", "wordlist for path/directory brute-force on found buckets")
	flagPathThread = flag.Int("path-threads", 10, "concurrent path probes per bucket")
	flagThreads    = flag.Int("t", 50, "concurrent bucket threads")
	flagOutput     = flag.String("o", "", "output file for hits (optional)")
	flagTimeout    = flag.Int("timeout", 5, "HTTP timeout in seconds (auth probe uses a fixed 30 s)")
	flagOnlyFound  = flag.Bool("found", false, "only print buckets that exist (suppress 404s)")
	flagQuiet      = flag.Bool("q", false, "suppress banner and summary")
	flagPrefix     = flag.String("prefix", "", "prefix to prepend to every bucket word (e.g. acme-)")
	flagSuffix     = flag.String("suffix", "", "suffix to append to every bucket word (e.g. -prod)")
	flagCheckWrite = flag.Bool("check-write", false, "test anonymous write access on discovered buckets (PUT + immediate DELETE)")
	flagAuth       = flag.Bool("auth", false, "authenticated mode: use 'gcloud' CLI to test access")
	flagFirebase   = flag.Bool("firebase", false, "also test <word>.appspot.com and <word>.firebasestorage.app as Firebase Storage buckets")
)

// ── Main ──────────────────────────────────────────────────────────────────────

func main() {
	flag.Parse()

	if !*flagQuiet {
		printBanner()
	}

	if *flagWordlist == "" {
		fmt.Fprintln(os.Stderr, "[!] use -w <wordlist>")
		flag.Usage()
		os.Exit(1)
	}

	if *flagAuth {
		if err := checkGcloudCLI(); err != nil {
			fmt.Fprintf(os.Stderr, "[!] %v\n", err)
			os.Exit(1)
		}
		if err := ensureGcloudLogin(*flagQuiet); err != nil {
			fmt.Fprintf(os.Stderr, "[!] gcloud auth failed: %v\n", err)
			os.Exit(1)
		}
		if !*flagQuiet {
			fmt.Fprintln(os.Stderr, "[*] auth mode enabled — authenticated probes will run on discovered buckets")
		}
	}

	var paths []string
	if *flagPaths != "" {
		var err error
		paths, err = loadWordlist(*flagPaths)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] cannot open paths wordlist: %v\n", err)
			os.Exit(1)
		}
		if !*flagQuiet {
			fmt.Fprintf(os.Stderr, "[*] path wordlist loaded: %d entries\n", len(paths))
		}
	}

	words, err := loadWordlist(*flagWordlist)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] cannot open wordlist: %v\n", err)
		os.Exit(1)
	}

	// Expand wordlist: -firebase appends .appspot.com and .firebasestorage.app variants.
	var buckets []string
	for _, w := range words {
		name := *flagPrefix + w + *flagSuffix
		buckets = append(buckets, name)
		if *flagFirebase {
			buckets = append(buckets, name+".appspot.com")
			buckets = append(buckets, name+".firebasestorage.app")
		}
	}

	var outFile *os.File
	if *flagOutput != "" {
		outFile, err = os.Create(*flagOutput)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] cannot create output file: %v\n", err)
			os.Exit(1)
		}
		defer outFile.Close()
	}

	timeout := time.Duration(*flagTimeout) * time.Second
	httpClient := &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	jobs := make(chan string, *flagThreads*2)
	results := make(chan Result, *flagThreads*2)

	var wg sync.WaitGroup
	for i := 0; i < *flagThreads; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for name := range jobs {
				results <- probe(name, paths, httpClient)
			}
		}()
	}

	go func() {
		wg.Wait()
		close(results)
	}()

	go func() {
		for _, name := range buckets {
			jobs <- name
		}
		close(jobs)
	}()

	total, found, public, writeOK, authOK := 0, 0, 0, 0, 0
	for r := range results {
		total++
		if *flagOnlyFound && !r.Exists {
			continue
		}
		if r.Exists {
			found++
		}
		if r.Public {
			public++
		}
		if r.WriteAllowed {
			writeOK++
		}
		if r.AuthOK {
			authOK++
		}
		out := formatResult(r)
		fmt.Println(out)
		if outFile != nil && r.Exists {
			fmt.Fprintln(outFile, out)
		}
	}

	if !*flagQuiet {
		summary := fmt.Sprintf("\n[*] done — checked: %d | found: %d | public: %d", total, found, public)
		if *flagCheckWrite {
			summary += fmt.Sprintf(" | write-access: %d", writeOK)
		}
		if *flagAuth {
			summary += fmt.Sprintf(" | auth-access: %d", authOK)
		}
		fmt.Fprintln(os.Stderr, summary)
	}
}

// ── Bucket probe ──────────────────────────────────────────────────────────────

func probe(name string, paths []string, client *http.Client) Result {
	r := Result{Name: name}

	url := fmt.Sprintf("%s/%s", gcsBase, name)
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
	resp, err := client.Do(req)
	if err != nil {
		return r
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 32768))
	bodyStr := string(body)
	gcsCode := extractGCSCode(bodyStr)

	switch {
	case resp.StatusCode == 200 && strings.Contains(bodyStr, "<ListBucketResult"):
		r.Exists = true
		r.Public = true
		r.ObjCount = countObjects(bodyStr)
		r.SampleKeys = extractKeys(bodyStr, 5)
		if r.ObjCount == 0 {
			r.PublicMsg = "LISTING ENABLED — bucket is empty"
		} else {
			r.PublicMsg = fmt.Sprintf("LISTING ENABLED — %d object(s)", r.ObjCount)
		}

	case resp.StatusCode == 403 && gcsCode == "UserProjectMissing":
		// Requester Pays bucket — exists but billing project required.
		r.Exists = true
		r.ReqPays = true
		r.PublicMsg = "403 UserProjectMissing (Requester Pays bucket)"

	case resp.StatusCode == 403:
		r.Exists = true
		if gcsCode != "" {
			r.PublicMsg = "403 " + gcsCode
		} else {
			r.PublicMsg = "403 AccessDenied"
		}

	case resp.StatusCode == 404:
		// NoSuchBucket or similar — bucket does not exist.
		return r

	default:
		return r
	}

	if r.Exists {
		if *flagCheckWrite {
			r.WriteAllowed, r.WriteMsg = probeWrite(name, client)
		}
		if len(paths) > 0 {
			r.Paths = probePaths(name, paths, client, *flagPathThread)
		}
		if *flagAuth {
			probeGcloud(&r, name)
		}
	}

	return r
}

// ── Write permission check ────────────────────────────────────────────────────

func probeWrite(bucketName string, client *http.Client) (bool, string) {
	key := fmt.Sprintf("gcsl-writetest-%d.txt", time.Now().UnixNano())
	targetURL := fmt.Sprintf("%s/%s/%s", gcsBase, bucketName, key)
	payload := "security-research-write-test"

	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPut, targetURL,
		strings.NewReader(payload))
	req.Header.Set("Content-Type", "text/plain")
	req.ContentLength = int64(len(payload))

	resp, err := client.Do(req)
	if err != nil {
		return false, ""
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()

	if resp.StatusCode == 200 {
		delReq, _ := http.NewRequestWithContext(context.Background(), http.MethodDelete, targetURL, nil)
		delResp, err := client.Do(delReq)
		if err == nil {
			io.Copy(io.Discard, delResp.Body)
			delResp.Body.Close()
		}
		return true, "write access confirmed — object uploaded and deleted"
	}

	return false, ""
}

// ── Path brute-force ──────────────────────────────────────────────────────────

func probePaths(bucketName string, paths []string, client *http.Client, threads int) []PathResult {
	jobs := make(chan string, len(paths))
	for _, p := range paths {
		jobs <- p
	}
	close(jobs)

	resultsCh := make(chan PathResult, len(paths))

	if threads > len(paths) {
		threads = len(paths)
	}

	var wg sync.WaitGroup
	for i := 0; i < threads; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for path := range jobs {
				pr := probeOnePath(bucketName, path, client)
				if pr.IsDir || pr.IsObj || pr.Denied {
					resultsCh <- pr
				}
			}
		}()
	}

	wg.Wait()
	close(resultsCh)

	var out []PathResult
	for pr := range resultsCh {
		out = append(out, pr)
	}
	return out
}

func probeOnePath(bucketName, path string, client *http.Client) PathResult {
	pr := PathResult{Path: path}
	base := fmt.Sprintf("%s/%s", gcsBase, bucketName)

	// 1. Prefix listing: GET /<bucket>?prefix=<path>/&delimiter=/
	prefixURL := fmt.Sprintf("%s?prefix=%s/&delimiter=/", base, path)
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, prefixURL, nil)
	resp, err := client.Do(req)
	if err == nil {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
		resp.Body.Close()
		bodyStr := string(body)

		switch resp.StatusCode {
		case 200:
			n := countObjects(bodyStr)
			cp := strings.Count(bodyStr, "<CommonPrefixes>")
			if n > 0 || cp > 0 {
				pr.IsDir = true
				pr.ObjCount = n
			}
		case 403:
			pr.Denied = true
		}
	}

	// 2. Object existence: HEAD /<bucket>/<path>
	headURL := fmt.Sprintf("%s/%s", base, path)
	reqHead, _ := http.NewRequestWithContext(context.Background(), http.MethodHead, headURL, nil)
	respHead, err := client.Do(reqHead)
	if err == nil {
		respHead.Body.Close()
		switch respHead.StatusCode {
		case 200:
			pr.IsObj = true
		case 403:
			pr.Denied = true
		}
	}

	return pr
}

// ── gcloud CLI probe ──────────────────────────────────────────────────────────

func probeGcloud(r *Result, bucketName string) {
	r.AuthChecked = true

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, "gcloud", "storage", "ls",
		fmt.Sprintf("gs://%s", bucketName),
		"--limit", "20")

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		r.AuthMsg = extractGcloudError(stderr.String())
		return
	}

	r.AuthOK = true
	prefix := fmt.Sprintf("gs://%s/", bucketName)
	for _, line := range strings.Split(strings.TrimSpace(stdout.String()), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		r.AuthObjects = append(r.AuthObjects, strings.TrimPrefix(line, prefix))
	}
}

func checkGcloudCLI() error {
	if _, err := exec.LookPath("gcloud"); err != nil {
		return fmt.Errorf("'gcloud' CLI not found in PATH\nInstall: https://cloud.google.com/sdk/docs/install")
	}
	return nil
}

func ensureGcloudLogin(quiet bool) error {
	out, err := exec.Command("gcloud", "auth", "list",
		"--filter=status:ACTIVE",
		"--format=value(account)").Output()
	if err == nil && strings.TrimSpace(string(out)) != "" {
		if !quiet {
			fmt.Fprintf(os.Stderr, "[*] gcloud: authenticated as %s\n", strings.TrimSpace(string(out)))
		}
		return nil
	}

	fmt.Fprintln(os.Stderr, "[*] gcloud: no active session — launching 'gcloud auth login'...")
	login := exec.Command("gcloud", "auth", "login")
	login.Stdin = os.Stdin
	login.Stdout = os.Stdout
	login.Stderr = os.Stderr
	return login.Run()
}

func extractGcloudError(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "unknown error"
	}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "ERROR:") {
			return strings.TrimSpace(strings.TrimPrefix(line, "ERROR:"))
		}
	}
	return firstLine(raw)
}

// ── GCS XML helpers ───────────────────────────────────────────────────────────

func extractGCSCode(body string) string {
	start := strings.Index(body, "<Code>")
	end := strings.Index(body, "</Code>")
	if start >= 0 && end > start {
		return body[start+6 : end]
	}
	return ""
}

// countObjects counts <Contents> blocks — each represents one object in GCS XML listings.
// Unlike S3 ListObjectsV2, the GCS XML API does not include a <KeyCount> field.
func countObjects(body string) int {
	return strings.Count(body, "<Contents>")
}

func extractKeys(body string, max int) []string {
	var keys []string
	rest := body
	for len(keys) < max {
		s := strings.Index(rest, "<Key>")
		e := strings.Index(rest, "</Key>")
		if s < 0 || e < 0 || e <= s {
			break
		}
		keys = append(keys, rest[s+5:e])
		rest = rest[e+6:]
	}
	return keys
}

func loadWordlist(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var lines []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		lines = append(lines, line)
	}
	return lines, scanner.Err()
}

func firstLine(s string) string {
	if idx := strings.IndexByte(s, '\n'); idx >= 0 {
		return strings.TrimSpace(s[:idx])
	}
	return strings.TrimSpace(s)
}

// ── Output ────────────────────────────────────────────────────────────────────

func formatResult(r Result) string {
	if !r.Exists {
		return fmt.Sprintf("[ ] storage.googleapis.com/%s", r.Name)
	}

	tag := "[+]"
	if r.Public {
		tag = "[!]"
	} else if r.ReqPays {
		tag = "[RP]"
	}

	access := r.PublicMsg
	if access == "" {
		access = "no response detail"
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("%s storage.googleapis.com/%s  %s", tag, r.Name, access))

	if r.Public && len(r.SampleKeys) > 0 {
		sb.WriteString("\n    keys: " + strings.Join(r.SampleKeys, ", "))
	}

	if r.WriteAllowed {
		sb.WriteString("\n    [WR!] " + r.WriteMsg)
	}

	for _, pr := range r.Paths {
		sb.WriteString("\n    " + formatPathResult(pr))
	}

	if r.AuthChecked {
		if r.AuthOK {
			if len(r.AuthObjects) == 0 {
				sb.WriteString("\n    [AUTH] ACCESS GRANTED — bucket accessible (empty or no list permission)")
			} else {
				sb.WriteString(fmt.Sprintf("\n    [AUTH] ACCESS GRANTED — %d object(s): %s",
					len(r.AuthObjects), strings.Join(r.AuthObjects, ", ")))
			}
		} else {
			sb.WriteString("\n    [AUTH] access denied — " + r.AuthMsg)
		}
	}

	return sb.String()
}

func formatPathResult(pr PathResult) string {
	switch {
	case pr.IsDir && pr.IsObj:
		return fmt.Sprintf("[DIR+OBJ] /%s/  → %d object(s) + exact object exists", pr.Path, pr.ObjCount)
	case pr.IsDir:
		if pr.ObjCount > 0 {
			return fmt.Sprintf("[DIR] /%s/  → %d object(s)", pr.Path, pr.ObjCount)
		}
		return fmt.Sprintf("[DIR] /%s/  → sub-directories found", pr.Path)
	case pr.IsObj:
		return fmt.Sprintf("[OBJ] /%s  → object exists", pr.Path)
	case pr.Denied:
		return fmt.Sprintf("[---] /%s  → 403 AccessDenied", pr.Path)
	default:
		return fmt.Sprintf("[ p ] /%s  → not found", pr.Path)
	}
}

func printBanner() {
	fmt.Fprintln(os.Stderr, `
   __ _  ___  ___| | ___  __ _| | _____
  / _  |/ __|/ __| |/ _ \/ _  | |/ / __|
 | (_| | (__\__ \ |  __/ (_| |   <\__ \
  \__, |\___|___/_|\___|\__,_|_|\_\___/
  |___/  Google Cloud Storage Hunter — bug bounty edition
`)
}
