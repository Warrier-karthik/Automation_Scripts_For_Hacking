package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Resp struct {
	target     string
	statusCode int
	word       string
	length     int64
	location   string
}

type soft404Baseline struct {
	active       bool
	statusCode   int
	baseBodyLen  int64 // normalized length with path length subtracted if reflected
	reflectsPath bool
}

func openFile(path string, dirTask *Task) ([]string, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		dirTask.Logf("[!] Wordlist file '%s' doesn't exist: %v\n", path, err)
		return nil, err
	}
	words := strings.Fields(string(content))
	return words, nil
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return strings.Repeat("a", nBytes*2)
	}
	return hex.EncodeToString(b)
}

func fetchProbe(ctx context.Context, client *http.Client, baseURL, pathSegment string) (int, int64, bool) {
	canaryURL := strings.TrimRight(baseURL, "/") + "/" + pathSegment
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, canaryURL, nil)
	if err != nil {
		return 0, 0, false
	}

	resp, err := client.Do(req)
	if err != nil {
		return 0, 0, false
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
	return resp.StatusCode, int64(len(body)), true
}

// probeBaseline sends two random canary paths of different lengths to detect catch-all 200/302 responses
// and determine whether the error page echoes the requested path in its body.
func probeBaseline(ctx context.Context, client *http.Client, baseURL string, dirTask *Task) soft404Baseline {
	shortPath := "nonexistent-" + randomHex(4)  // 20 chars
	longPath := "nonexistent-" + randomHex(20)  // 52 chars (delta = +32 chars)

	code1, len1, ok1 := fetchProbe(ctx, client, baseURL, shortPath)
	if !ok1 || code1 == http.StatusNotFound {
		return soft404Baseline{}
	}

	code2, len2, ok2 := fetchProbe(ctx, client, baseURL, longPath)
	if !ok2 || code2 != code1 {
		dirTask.Logf("[*] Wildcard baseline on %s: HTTP %d (len=%d)\n", baseURL, code1, len1)
		return soft404Baseline{
			active:      true,
			statusCode:  code1,
			baseBodyLen: len1,
		}
	}

	pathDelta := int64(len(longPath) - len(shortPath))
	bodyDelta := len2 - len1

	// Check if body length grew proportionally to the longer URL path (e.g. reflected 1x or 2x in HTML)
	if bodyDelta > 0 && bodyDelta%pathDelta == 0 {
		multiplier := bodyDelta / pathDelta
		normalizedLen := len1 - multiplier*int64(len(shortPath))
		dirTask.Logf("[*] Wildcard baseline on %s: HTTP %d (reflects path %dx, base_len=%d) — filtering matching responses\n",
			baseURL, code1, multiplier, normalizedLen)
		return soft404Baseline{
			active:       true,
			statusCode:   code1,
			baseBodyLen:  normalizedLen,
			reflectsPath: true,
		}
	}

	dirTask.Logf("[*] Wildcard baseline on %s: HTTP %d (len=%d ±5%%) — filtering matching responses\n",
		baseURL, code1, len1)
	return soft404Baseline{
		active:      true,
		statusCode:  code1,
		baseBodyLen: len1,
	}
}

func (b soft404Baseline) matches(statusCode int, bodyLen int64, word string) bool {
	if !b.active || statusCode != b.statusCode {
		return false
	}

	expected := b.baseBodyLen
	if b.reflectsPath {
		expected += int64(len(strings.TrimLeft(word, "/")))
	}

	diff := bodyLen - expected
	if diff < 0 {
		diff = -diff
	}

	// Allow a small tolerance (16 bytes or 2%) for dynamic timestamps/CSRF tokens
	tolerance := int64(16)
	if pct := expected / 50; pct > tolerance {
		tolerance = pct
	}

	return diff <= tolerance
}

func busting(ctx context.Context, targetIP, path string, targetURLs []string, dirTask *Task) []Resp {
	var responses []Resp
	var respMu sync.Mutex
	var errCount atomic.Int64

	dirTask.SetStatus("RUNNING")

	words, err := openFile(path, dirTask)
	if err != nil {
		dirTask.SetStatus("ERROR")
		return responses
	}

	dialer := &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
	}

	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			// Pin connections to the exact targetIP scanned by nmap while preserving domain Host & TLS SNI
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				_, port, err := net.SplitHostPort(addr)
				if err != nil {
					return dialer.DialContext(ctx, network, addr)
				}
				return dialer.DialContext(ctx, network, net.JoinHostPort(targetIP, port))
			},
			TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
			MaxIdleConnsPerHost: 25,
		},
		// Prevent auto-following 301/302 -> login page as false-positive 200 OK
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	const workerCount = 20

	for _, baseURL := range targetURLs {
		if ctx.Err() != nil {
			break
		}

		dirTask.Logf("[*] Busting %s (pinned to %s) with %d words (%d workers)...\n",
			baseURL, targetIP, len(words), workerCount)
		baseline := probeBaseline(ctx, client, baseURL, dirTask)
		dirTask.Logf("\n")

		jobs := make(chan string, len(words))
		for _, w := range words {
			jobs <- w
		}
		close(jobs)

		var poolWG sync.WaitGroup
		for i := 0; i < workerCount; i++ {
			poolWG.Add(1)
			go func() {
				defer poolWG.Done()
				for word := range jobs {
					if ctx.Err() != nil {
						return
					}

					cleanWord := strings.TrimLeft(word, "/")
					fullURL := strings.TrimRight(baseURL, "/") + "/" + cleanWord
					req, err := http.NewRequestWithContext(ctx, http.MethodGet, fullURL, nil)
					if err != nil {
						errCount.Add(1)
						continue
					}

					resp, err := client.Do(req)
					if err != nil {
						if ctx.Err() == nil {
							errCount.Add(1)
						}
						continue
					}

					body, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
					resp.Body.Close()
					bodyLen := int64(len(body))

					if resp.StatusCode == http.StatusNotFound {
						continue
					}

					if baseline.matches(resp.StatusCode, bodyLen, cleanWord) {
						continue
					}

					redir := resp.Header.Get("Location")
					found := Resp{
						target:     baseURL,
						word:       cleanWord,
						statusCode: resp.StatusCode,
						length:     bodyLen,
						location:   redir,
					}

					respMu.Lock()
					responses = append(responses, found)
					respMu.Unlock()

					loc := ""
					if redir != "" {
						loc = " -> " + redir
					}
					dirTask.Logf("[%d] (len=%d) /%s%s\n", resp.StatusCode, bodyLen, cleanWord, loc)
				}
			}()
		}

		poolWG.Wait()
		dirTask.Logf("\n")
	}

	// Sort collected findings cleanly by target, status code, then path
	sort.Slice(responses, func(i, j int) bool {
		if responses[i].target != responses[j].target {
			return responses[i].target < responses[j].target
		}
		if responses[i].statusCode != responses[j].statusCode {
			return responses[i].statusCode < responses[j].statusCode
		}
		return responses[i].word < responses[j].word
	})

	dirTask.Logf("=== SORTED SUMMARY (%d endpoints found | %d failed requests) ===\n",
		len(responses), errCount.Load())
	for _, r := range responses {
		loc := ""
		if r.location != "" {
			loc = " -> " + r.location
		}
		dirTask.Logf("  [%d] %-35s (len=%d)%s\n", r.statusCode, r.target+"/"+r.word, r.length, loc)
	}

	if ctx.Err() != nil {
		dirTask.SetStatus("CANCELLED")
		return responses
	}

	dirTask.SetStatus("DONE")
	return responses
}
