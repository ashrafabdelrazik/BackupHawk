// BackupHawk - per-domain content discovery fuzzer
//
// Generates a domain-aware wordlist of likely backup / archive / config
// filenames (e.g. example.tar.gz, example-backup.zip, htdocs.rar,
// www.example.sql, example.com.cfg ...) and probes them over HTTP(S)
// with a concurrent worker pool, rendering a live terminal dashboard:
// a fixed ASCII logo, a fixed progress bar + results counter, and a
// scrolling 10-line activity log underneath — all pinned in place.
//
// Intended for authorized security testing / bug bounty recon only.
//
// Build:
//   go build -o backuphawk backuphawk.go
//
// Usage:
//   ./backuphawk -d example.com
//   ./backuphawk -l domains.txt -o results.txt -c 40
//   ./backuphawk -d example.com -scheme https -ext-file extra_ext.txt -words-file extra_words.txt
//
package main

import (
	"bufio"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ---------------------------------------------------------------------
// Wordlist generation
// ---------------------------------------------------------------------

var baseWords = []string{
	"www", "html", "htdocs", "public_html", "web", "site", "backup",
	"backups", "old", "old_site", "new", "dev", "staging", "stage",
	"test", "tmp", "temp", "data", "database", "db", "dump", "dumps",
	"export", "archive", "archives", "src", "source", "release",
	"build", "app", "root", "home", "full", "complete", "config",
	"conf", "settings", "env", "prod", "production", "current",
	"latest", "final", "copy", "www-data", "wp", "wordpress", "cms",
	"admin", "private", "files", "upload", "uploads", "assets",
	"static", "storage", "media",
}

var archiveExts = []string{
	"tar.gz", "tgz", "tar.bz2", "tbz2", "tar", "zip", "rar", "7z", "7ze",
	"gz", "bz2", "xz", "zst", "tar.xz",
}

var dbExts = []string{
	"sql", "sql.gz", "sql.zip", "sql.tar.gz", "sqlite", "sqlite3",
	"db", "bak", "mdb", "dump",
}

var configExts = []string{
	"cfg", "conf", "ini", "yml", "yaml", "json", "xml", "env", "properties",
	"toml", "config",
}

var miscExts = []string{
	"bak", "backup", "old", "orig", "save", "swp", "log", "txt", "csv",
}

var allExts = dedupe(concat(archiveExts, dbExts, configExts, miscExts))

func domainVariants(domain string) []string {
	domain = strings.ToLower(strings.TrimSpace(domain))
	domain = strings.TrimPrefix(domain, "http://")
	domain = strings.TrimPrefix(domain, "https://")
	domain = strings.TrimSuffix(domain, "/")

	set := map[string]bool{domain: true}
	labels := strings.Split(domain, ".")
	if len(labels) > 0 {
		set[labels[0]] = true
	}
	if len(labels) >= 2 {
		set[strings.Join(labels[:len(labels)-1], ".")] = true
	}
	if len(labels) >= 3 {
		set[strings.Join(labels[:len(labels)-2], ".")] = true
	}

	normalized := map[string]bool{}
	for s := range set {
		normalized[s] = true
		normalized[strings.ReplaceAll(s, ".", "")] = true
		normalized[strings.ReplaceAll(s, ".", "-")] = true
		normalized[strings.ReplaceAll(s, ".", "_")] = true
	}

	out := make([]string, 0, len(normalized))
	for s := range normalized {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

func buildCandidates(domain string, extraWords, extraExts []string) []string {
	stems := dedupe(concat(domainVariants(domain), baseWords, extraWords))

	primary := domain
	if labels := strings.Split(domain, "."); len(labels) > 0 {
		primary = labels[0]
	}
	combos := []string{}
	seps := []string{"-", "_", "."}
	comboWords := []string{"backup", "old", "www", "htdocs", "db", "dump", "full", "site"}
	for _, w := range comboWords {
		for _, sep := range seps {
			combos = append(combos, w+sep+primary)
			combos = append(combos, primary+sep+w)
		}
	}
	stems = dedupe(concat(stems, combos))

	exts := dedupe(concat(allExts, extraExts))

	paths := make([]string, 0, len(stems)*len(exts))
	seen := map[string]bool{}
	for _, s := range stems {
		for _, e := range exts {
			p := s + "." + e
			if !seen[p] {
				seen[p] = true
				paths = append(paths, p)
			}
		}
	}
	return paths
}

func concat(lists ...[]string) []string {
	out := []string{}
	for _, l := range lists {
		out = append(out, l...)
	}
	return out
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func readLines(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	return out, sc.Err()
}

// ---------------------------------------------------------------------
// File-type verification
//
// A 200 response isn't proof a file is real — plenty of servers return
// 200 with an HTML error/landing page for anything, or a tiny empty
// placeholder. Once we see a 200/206, we double-check that what came
// back actually looks like the file the extension claims to be, by
// checking the response's Content-Type header AND the raw magic bytes
// at the start of the body against known file signatures.
// ---------------------------------------------------------------------

// magicSignatures maps a file extension to the possible byte sequences
// its content should start with. Extensions not listed here have no
// reliable fixed-offset magic number (plain text formats), so they're
// verified only via the HTML/content-type heuristics below.
var magicSignatures = map[string][][]byte{
	"zip":     {{0x50, 0x4B, 0x03, 0x04}, {0x50, 0x4B, 0x05, 0x06}, {0x50, 0x4B, 0x07, 0x08}},
	"rar":     {{0x52, 0x61, 0x72, 0x21, 0x1A, 0x07}},
	"7z":      {{0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C}},
	"7ze":     {{0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C}},
	"gz":      {{0x1F, 0x8B}},
	"tgz":     {{0x1F, 0x8B}},
	"tar.gz":  {{0x1F, 0x8B}},
	"sql.gz":  {{0x1F, 0x8B}},
	"bz2":     {{0x42, 0x5A, 0x68}},
	"tbz2":    {{0x42, 0x5A, 0x68}},
	"tar.bz2": {{0x42, 0x5A, 0x68}},
	"xz":      {{0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00}},
	"tar.xz":  {{0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00}},
	"zst":     {{0x28, 0xB5, 0x2F, 0xFD}},
	"sqlite":  {{0x53, 0x51, 0x4C, 0x69, 0x74, 0x65, 0x20, 0x66, 0x6F, 0x72, 0x6D, 0x61, 0x74, 0x20, 0x33, 0x00}},
	"sqlite3": {{0x53, 0x51, 0x4C, 0x69, 0x74, 0x65, 0x20, 0x66, 0x6F, 0x72, 0x6D, 0x61, 0x74, 0x20, 0x33, 0x00}},
	"mdb":     {{0x00, 0x01, 0x00, 0x00, 0x53, 0x74, 0x61, 0x6E, 0x64, 0x61, 0x72, 0x64, 0x20}},
	"pdf":     {{0x25, 0x50, 0x44, 0x46}},
}

// contentTypeHints maps an extension to Content-Type substrings that are
// plausible for it. Used as a soft signal, not a hard requirement, since
// misconfigured servers frequently send the wrong Content-Type for
// perfectly real files.
var contentTypeHints = map[string][]string{
	"zip": {"zip", "octet-stream"}, "rar": {"rar", "octet-stream"},
	"7z": {"7z", "octet-stream"}, "7ze": {"7z", "octet-stream"},
	"gz": {"gzip", "octet-stream"}, "tgz": {"gzip", "octet-stream"}, "tar.gz": {"gzip", "octet-stream"}, "sql.gz": {"gzip", "octet-stream"},
	"bz2": {"bzip2", "octet-stream"}, "tbz2": {"bzip2", "octet-stream"}, "tar.bz2": {"bzip2", "octet-stream"},
	"xz": {"octet-stream"}, "tar.xz": {"octet-stream"}, "zst": {"octet-stream"},
	"sql": {"sql", "text", "octet-stream"}, "sqlite": {"octet-stream"}, "sqlite3": {"octet-stream"},
	"db": {"octet-stream"}, "mdb": {"octet-stream"},
	"json": {"json", "text"}, "xml": {"xml", "text"}, "yml": {"yaml", "text"}, "yaml": {"yaml", "text"},
	"csv": {"csv", "text"}, "txt": {"text"}, "log": {"text", "octet-stream"},
	"pdf": {"pdf"},
}

// multiPartExts lists extensions containing a dot (e.g. "tar.gz") so
// extMatchFromPath can prefer the longer, more specific match over the
// shorter one (e.g. prefer "tar.gz" over just "gz").
var multiPartExts = []string{"tar.gz", "sql.gz", "sql.zip", "sql.tar.gz", "tar.bz2", "tar.xz"}

// extMatchFromPath returns the best-matching known extension suffix of a
// candidate path, checking multi-part extensions first.
func extMatchFromPath(path string) string {
	for _, e := range multiPartExts {
		if strings.HasSuffix(path, "."+e) {
			return e
		}
	}
	idx := strings.LastIndex(path, ".")
	if idx == -1 {
		return ""
	}
	return path[idx+1:]
}

// looksLikeHTML sniffs the first bytes of a body for common HTML/text
// error-page openers, which is a strong signal the "hit" is actually a
// generic error/landing page rather than the real file.
func looksLikeHTML(head []byte) bool {
	h := strings.ToLower(strings.TrimSpace(string(head)))
	prefixes := []string{"<!doctype html", "<html", "<head", "<?xml version", "<body"}
	for _, p := range prefixes {
		if strings.HasPrefix(h, p) {
			return true
		}
	}
	return false
}

// verifyHit cross-checks a 200/206 response's Content-Type header and raw
// body bytes against what the file extension claims to be, and returns a
// verdict of CONFIRMED, SUSPICIOUS, or UNKNOWN plus a short reason.
func verifyHit(path, contentType string, head []byte, size int64) (verdict, reason string) {
	ext := extMatchFromPath(path)
	ct := strings.ToLower(contentType)

	if size == 0 {
		return "SUSPICIOUS", "empty response body"
	}
	if looksLikeHTML(head) {
		return "SUSPICIOUS", "body looks like an HTML page, not a file"
	}
	if strings.Contains(ct, "text/html") {
		return "SUSPICIOUS", "content-type is text/html"
	}

	if sigs, ok := magicSignatures[ext]; ok {
		for _, sig := range sigs {
			if len(head) >= len(sig) && bytesEqual(head[:len(sig)], sig) {
				verdict = "CONFIRMED"
				reason = fmt.Sprintf("magic bytes match .%s signature", ext)
				return
			}
		}
		return "SUSPICIOUS", fmt.Sprintf("magic bytes do NOT match expected .%s signature", ext)
	}

	if hints, ok := contentTypeHints[ext]; ok && ct != "" {
		for _, hint := range hints {
			if strings.Contains(ct, hint) {
				return "CONFIRMED", fmt.Sprintf("content-type %q consistent with .%s", contentType, ext)
			}
		}
		return "SUSPICIOUS", fmt.Sprintf("content-type %q unexpected for .%s", contentType, ext)
	}

	// No known signature or content-type hint for this extension (e.g.
	// .conf, .ini, .cfg, .bak, .old...) and it didn't look like HTML —
	// treat as plausible but unverified rather than confirmed.
	return "UNKNOWN", "no signature/content-type reference available for this extension"
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------------
// Probing
// ---------------------------------------------------------------------

type result struct {
	URL           string
	Status        int
	ContentLength int64
	ContentType   string
	Note          string
	Verdict       string // CONFIRMED / SUSPICIOUS / UNKNOWN, only set for 200/206
	VerdictReason string
}

type prober struct {
	client        *http.Client
	scheme        string
	method        string
	baselineSizes map[string]int64
	baselineMu    sync.Mutex
}

func newProber(scheme, method string, timeout time.Duration, insecure bool) *prober {
	tr := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: insecure},
		MaxIdleConnsPerHost: 50,
	}
	client := &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return &prober{
		client:        client,
		scheme:        scheme,
		method:        method,
		baselineSizes: map[string]int64{},
	}
}

func (p *prober) calibrate(host string) {
	junk := fmt.Sprintf("__backuphawk_calibration_%d.bin", time.Now().UnixNano())
	u := fmt.Sprintf("%s://%s/%s", p.scheme, host, junk)
	req, err := http.NewRequest(p.method, u, nil)
	if err != nil {
		return
	}
	req.Header.Set("User-Agent", "BackupHawk/1.0 (+authorized-security-testing)")
	resp, err := p.client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	n, _ := io.Copy(io.Discard, resp.Body)
	p.baselineMu.Lock()
	p.baselineSizes[host] = n
	p.baselineMu.Unlock()
}

func (p *prober) probe(host, path string) (*result, error) {
	u := fmt.Sprintf("%s://%s/%s", p.scheme, host, path)
	req, err := http.NewRequest(p.method, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "BackupHawk/1.0 (+authorized-security-testing)")
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	// Capture the first 512 bytes for magic-byte sniffing, then drain the
	// rest (capped) so we still get an accurate total size.
	head := make([]byte, 512)
	hn, _ := io.ReadFull(resp.Body, head)
	if hn < 0 {
		hn = 0
	}
	head = head[:hn]
	restN, _ := io.Copy(io.Discard, io.LimitReader(resp.Body, 5<<20))
	n := int64(hn) + restN

	note := ""
	p.baselineMu.Lock()
	base, ok := p.baselineSizes[host]
	p.baselineMu.Unlock()
	if ok && resp.StatusCode == 200 && n == base {
		note = "soft-404"
	}

	r := &result{
		URL:           u,
		Status:        resp.StatusCode,
		ContentLength: n,
		ContentType:   resp.Header.Get("Content-Type"),
		Note:          note,
	}

	if (resp.StatusCode == 200 || resp.StatusCode == 206) && note != "soft-404" {
		r.Verdict, r.VerdictReason = verifyHit(path, r.ContentType, head, n)
	}

	return r, nil
}

func isInteresting(r *result) bool {
	if r.Note == "soft-404" {
		return false
	}
	switch {
	case r.Status == 200, r.Status == 206:
		return true
	case r.Status >= 300 && r.Status < 400:
		return true
	case r.Status == 401 || r.Status == 403:
		return true
	default:
		return false
	}
}

// ---------------------------------------------------------------------
// Live dashboard UI
// ---------------------------------------------------------------------

const logoArt = `
██████╗  █████╗  ██████╗██╗  ██╗██╗   ██╗██████╗ ██╗  ██╗ █████╗ ██╗    ██╗██╗  ██╗
██╔══██╗██╔══██╗██╔════╝██║ ██╔╝██║   ██║██╔══██╗██║  ██║██╔══██╗██║    ██║██║ ██╔╝
██████╔╝███████║██║     █████╔╝ ██║   ██║██████╔╝███████║███████║██║ █╗ ██║█████╔╝
██╔══██╗██╔══██║██║     ██╔═██╗ ██║   ██║██╔═══╝ ██╔══██║██╔══██║██║███╗██║██╔═██╗
██████╔╝██║  ██║╚██████╗██║  ██╗╚██████╔╝██║     ██║  ██║██║  ██║╚███╔███╔╝██║  ██╗
╚═════╝ ╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝ ╚═════╝ ╚═╝     ╚═╝  ╚═╝╚═╝  ╚═╝ ╚══╝╚══╝ ╚═╝  ╚═╝
                     ⢀⣠⣴⣶⣶⣦⣄⡀        find what got left behind
                   ⣠⣾⣿⡿⠛⠉⠉⠛⢿⣿⣷⣄       per-domain content discovery fuzzer
                  ⣼⣿⡟⠀⠀⢀⣤⣄⠀⠀⢻⣿⣧
                  ⣿⣿⠁⠀⠀⠾⠿⠿⠀⠀⠈⣿⣿
                  ⢿⣿⡄⠀⠀⠀⠀⠀⠀⠀⢠⣿⡿
                   ⠻⣿⣶⣤⣤⣤⣤⣤⣶⣿⠟
`

const barWidth = 50

type uiState struct {
	mu        sync.Mutex
	total     int64
	done      int64
	hits      int64
	errors    int64
	domain    string
	startedAt time.Time
	logLines  []string // fixed capacity ring buffer, newest last
}

func newUI(logCapacity int) *uiState {
	return &uiState{
		logLines:  make([]string, 0, logCapacity),
		startedAt: time.Now(),
	}
}

func (u *uiState) setDomain(d string, total int64) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.domain = d
	u.total = total
	u.done = 0
	u.hits = 0
}

func (u *uiState) addLog(line string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.logLines = append(u.logLines, line)
	if len(u.logLines) > 10 {
		u.logLines = u.logLines[len(u.logLines)-10:]
	}
}

func (u *uiState) incDone() {
	atomic.AddInt64(&u.done, 1)
}

func (u *uiState) incHits() {
	atomic.AddInt64(&u.hits, 1)
}

func (u *uiState) incErrors() {
	atomic.AddInt64(&u.errors, 1)
}

// render draws the fixed logo + progress bar + counters, then the
// scrolling 10-line log, repainting in place using ANSI cursor control.
func (u *uiState) render(first bool) {
	u.mu.Lock()
	domain := u.domain
	total := u.total
	done := atomic.LoadInt64(&u.done)
	hits := atomic.LoadInt64(&u.hits)
	errs := atomic.LoadInt64(&u.errors)
	elapsed := time.Since(u.startedAt).Round(time.Second)
	logCopy := make([]string, len(u.logLines))
	copy(logCopy, u.logLines)
	u.mu.Unlock()

	var b strings.Builder

	if first {
		b.WriteString("\033[2J") // clear whole screen once
	}
	b.WriteString("\033[H") // move cursor home

	b.WriteString("\033[36m")
	b.WriteString(logoArt)
	b.WriteString("\033[0m\n")

	pct := 0.0
	if total > 0 {
		pct = float64(done) / float64(total) * 100
	}
	filled := int(float64(barWidth) * pct / 100)
	if filled > barWidth {
		filled = barWidth
	}
	bar := "\033[32m" + strings.Repeat("█", filled) + "\033[90m" + strings.Repeat("░", barWidth-filled) + "\033[0m"

	fmt.Fprintf(&b, " Target : \033[1m%-40s\033[0m\n", domain)
	fmt.Fprintf(&b, " Progress [%s] %6.2f%%  (%d/%d)\n", bar, pct, done, total)
	fmt.Fprintf(&b, " \033[32mHits: %-6d\033[0m \033[31mErrors: %-6d\033[0m Elapsed: %-10s\n", hits, errs, elapsed)
	b.WriteString("\033[2K \033[1mRecent activity\033[0m\n")
	b.WriteString(" " + strings.Repeat("─", 78) + "\n")

	for i := 0; i < 10; i++ {
		b.WriteString("\033[2K") // clear the line before writing (prevents leftover chars)
		if i < len(logCopy) {
			line := logCopy[i]
			if len(line) > 100 {
				line = line[:100]
			}
			fmt.Fprintf(&b, " %s\n", line)
		} else {
			b.WriteString("\n")
		}
	}

	fmt.Print(b.String())
}

func (u *uiState) startRenderLoop(stop <-chan struct{}) {
	first := true
	ticker := time.NewTicker(150 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			u.render(first)
			first = false
		case <-stop:
			u.render(false)
			return
		}
	}
}

// ---------------------------------------------------------------------
// Orchestration
// ---------------------------------------------------------------------

func fuzzDomain(domain string, paths []string, p *prober, concurrency int, delay time.Duration, out *os.File, outMu *sync.Mutex, ui *uiState) {
	host := domain
	p.calibrate(host)
	ui.setDomain(domain, int64(len(paths)))
	ui.addLog(fmt.Sprintf("[*] calibrated soft-404 baseline for %s", host))

	jobs := make(chan string, concurrency*2)
	var wg sync.WaitGroup

	worker := func() {
		defer wg.Done()
		for path := range jobs {
			r, err := p.probe(host, path)
			ui.incDone()
			if err != nil {
				ui.incErrors()
			} else if isInteresting(r) {
				ui.incHits()
				line := fmt.Sprintf("[%d] %-70s size=%d ct=%s", r.Status, r.URL, r.ContentLength, r.ContentType)
				if r.Verdict != "" {
					line += fmt.Sprintf(" verdict=%s (%s)", r.Verdict, r.VerdictReason)
				}
				color := "\033[32m" // green = confirmed / non-200 hit
				if r.Verdict == "SUSPICIOUS" {
					color = "\033[33m" // yellow = 200 but looks fake
				}
				ui.addLog(color + line + "\033[0m")
				if out != nil {
					outMu.Lock()
					fmt.Fprintln(out, line)
					outMu.Unlock()
				}
			} else {
				ui.addLog(fmt.Sprintf("[%d] %s", r.Status, r.URL))
			}
			if delay > 0 {
				time.Sleep(delay)
			}
		}
	}

	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go worker()
	}
	for _, path := range paths {
		jobs <- path
	}
	close(jobs)
	wg.Wait()
}

func main() {
	var (
		domain      = flag.String("d", "", "single target domain (e.g. example.com)")
		listFile    = flag.String("l", "", "file with one domain per line")
		outFile     = flag.String("o", "", "write hits to this file as well as the dashboard")
		concurrency = flag.Int("c", 25, "concurrent requests per domain")
		scheme      = flag.String("scheme", "https", "http or https")
		method      = flag.String("method", "GET", "HTTP method (GET or HEAD recommended)")
		timeoutSec  = flag.Int("timeout", 8, "per-request timeout in seconds")
		delayMs     = flag.Int("delay", 0, "delay between requests per worker, in ms")
		insecureTLS = flag.Bool("insecure", true, "skip TLS certificate verification")
		extWordsF   = flag.String("words-file", "", "extra file of stem words to append")
		extExtF     = flag.String("ext-file", "", "extra file of extensions to append")
		dryRun      = flag.Bool("dry-run", false, "print the generated wordlist and exit (no requests, no dashboard)")
		noUI        = flag.Bool("no-ui", false, "disable the live dashboard, print plain lines instead")
	)
	flag.Parse()

	if *domain == "" && *listFile == "" {
		fmt.Fprintln(os.Stderr, "usage: backuphawk -d example.com   OR   backuphawk -l domains.txt")
		flag.PrintDefaults()
		os.Exit(1)
	}
	if *method != "GET" && *method != "HEAD" {
		fmt.Fprintln(os.Stderr, "method must be GET or HEAD")
		os.Exit(1)
	}

	var domains []string
	if *domain != "" {
		domains = append(domains, *domain)
	}
	if *listFile != "" {
		lines, err := readLines(*listFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed to read -l file: %v\n", err)
			os.Exit(1)
		}
		domains = append(domains, lines...)
	}

	var extraWords, extraExts []string
	if *extWordsF != "" {
		w, err := readLines(*extWordsF)
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed to read -words-file: %v\n", err)
			os.Exit(1)
		}
		extraWords = w
	}
	if *extExtF != "" {
		e, err := readLines(*extExtF)
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed to read -ext-file: %v\n", err)
			os.Exit(1)
		}
		extraExts = e
	}

	var out *os.File
	var outMu sync.Mutex
	if *outFile != "" {
		f, err := os.Create(*outFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed to create -o file: %v\n", err)
			os.Exit(1)
		}
		defer f.Close()
		out = f
	}

	if *dryRun {
		for _, d := range domains {
			d = strings.TrimSpace(d)
			if d == "" {
				continue
			}
			if u, err := url.Parse(d); err == nil && u.Host != "" {
				d = u.Host
			}
			paths := buildCandidates(d, extraWords, extraExts)
			for _, path := range paths {
				fmt.Printf("%s://%s/%s\n", *scheme, d, path)
			}
		}
		return
	}

	p := newProber(*scheme, *method, time.Duration(*timeoutSec)*time.Second, *insecureTLS)
	delay := time.Duration(*delayMs) * time.Millisecond

	if *noUI {
		for _, d := range domains {
			d = strings.TrimSpace(d)
			if d == "" {
				continue
			}
			if u, err := url.Parse(d); err == nil && u.Host != "" {
				d = u.Host
			}
			paths := buildCandidates(d, extraWords, extraExts)
			fmt.Fprintf(os.Stderr, "[%s] generated %d candidate paths\n", d, len(paths))
			p.calibrate(d)
			jobs := make(chan string, *concurrency*2)
			var wg sync.WaitGroup
			for i := 0; i < *concurrency; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for path := range jobs {
						r, err := p.probe(d, path)
						if err == nil && isInteresting(r) {
							line := fmt.Sprintf("[%d] %-70s size=%d ct=%s", r.Status, r.URL, r.ContentLength, r.ContentType)
							if r.Verdict != "" {
								line += fmt.Sprintf(" verdict=%s (%s)", r.Verdict, r.VerdictReason)
							}
							fmt.Println(line)
							if out != nil {
								outMu.Lock()
								fmt.Fprintln(out, line)
								outMu.Unlock()
							}
						}
						if delay > 0 {
							time.Sleep(delay)
						}
					}
				}()
			}
			for _, path := range paths {
				jobs <- path
			}
			close(jobs)
			wg.Wait()
		}
		return
	}

	ui := newUI(10)
	stop := make(chan struct{})
	go ui.startRenderLoop(stop)

	for _, d := range domains {
		d = strings.TrimSpace(d)
		if d == "" {
			continue
		}
		if u, err := url.Parse(d); err == nil && u.Host != "" {
			d = u.Host
		}
		paths := buildCandidates(d, extraWords, extraExts)
		fuzzDomain(d, paths, p, *concurrency, delay, out, &outMu, ui)
	}

	close(stop)
	time.Sleep(200 * time.Millisecond)
	fmt.Println("\n\033[1mDone.\033[0m")
}
