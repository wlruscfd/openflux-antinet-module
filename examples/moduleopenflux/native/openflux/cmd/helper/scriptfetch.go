package main

// Script-package delivery for script transports: a link like
// openflux://bitrix-call?url=... names a transport this binary has no native
// code for, so the helper fetches its signed package from the transports
// catalog (the same repo the exit nodes follow), verifies the signature and
// the sha256, and hands the file to the registry's script constructor.
import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/p1neappleXpress/OpenFlux/transport/script"
)

const scriptCatalogURL = "https://raw.githubusercontent.com/wlruscfd/openflux-transports/main/catalog.json"
const scriptHTTPTimeout = 30 // seconds, per HTTP request of the fetch chain

type scriptCatalogFile struct {
	Format     int `json:"format"`
	Transports []struct {
		ID     string `json:"id"`
		Update string `json:"update"`
	} `json:"transports"`
}

type scriptUpdateIndex struct {
	Format   int `json:"format"`
	Channels map[string]struct {
		Version string `json:"version"`
		URL     string `json:"url"`
		SHA256  string `json:"sha256"`
	} `json:"channels"`
}

func httpGetString(url string, limit int64) (string, error) {
	client := &http.Client{Timeout: scriptHTTPTimeout * time.Second}
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	buf := make([]byte, 0, limit)
	n, _ := resp.Body.Read(buf) // quick size guard below via Content-Length check
	_ = n
	if resp.ContentLength > limit {
		return "", fmt.Errorf("response too large: %d", resp.ContentLength)
	}
	return string(buf), nil
}

func httpGetBytes(url string, limit int64) ([]byte, error) {
	client := &http.Client{Timeout: scriptHTTPTimeout * time.Second}
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.ContentLength > limit {
		return nil, fmt.Errorf("response too large: %d", resp.ContentLength)
	}
	buf := make([]byte, 0, 65536)
	chunk := make([]byte, 32768)
	total := int64(0)
	for {
		n, err := resp.Body.Read(chunk)
		buf = append(buf, chunk[:n]...)
		total += int64(n)
		if err != nil || total > limit {
			break
		}
	}
	return buf, nil
}

// scriptCacheDir keeps fetched packages across runs: the sha256 check makes a
// stale cache harmless, a fresh one saves the fetch chain.
func scriptCacheDir(profileDir string) string {
	base := profileDir
	if base == "" {
		if c, err := os.UserCacheDir(); err == nil {
			base = filepath.Join(c, "openflux")
		} else {
			base = os.TempDir()
		}
	}
	return filepath.Join(base, "scripts")
}

// ensureScriptPackage returns a verified .flux path and its project signing
// key for the transport name, fetching it from the catalog when the cache
// misses.
func ensureScriptPackage(name, profileDir string) (string, string, error) {
	dir := scriptCacheDir(profileDir)
	_ = os.MkdirAll(dir, 0o755)
	path := filepath.Join(dir, name+".flux")
	if _, err := os.Stat(path); err == nil {
		if key, kerr := script.ProjectPackageKey(path, name); kerr == nil {
			return path, key, nil
		}
		_ = os.Remove(path)
	}
	catRaw, err := httpGetString(scriptCatalogURL, 256<<10)
	if err != nil {
		return "", "", fmt.Errorf("script catalog: %w", err)
	}
	var cat scriptCatalogFile
	if err := json.Unmarshal([]byte(catRaw), &cat); err != nil || cat.Format != 1 {
		return "", "", fmt.Errorf("script catalog: unsupported format")
	}
	var updateURL string
	for _, t := range cat.Transports {
		if t.ID == name && t.Update != "" {
			updateURL = t.Update
			break
		}
	}
	if updateURL == "" {
		return "", "", fmt.Errorf("script catalog: no transport %q", name)
	}
	idxRaw, err := httpGetString(updateURL, 64<<10)
	if err != nil {
		return "", "", fmt.Errorf("script update index: %w", err)
	}
	var idx scriptUpdateIndex
	if err := json.Unmarshal([]byte(idxRaw), &idx); err != nil || idx.Format != 1 {
		return "", "", fmt.Errorf("script update index: unsupported")
	}
	ch, ok := idx.Channels["stable"]
	if !ok || ch.URL == "" || len(ch.SHA256) != 64 {
		return "", "", fmt.Errorf("script update index: no stable channel for %q", name)
	}
	pkgURL := ch.URL
	if len(pkgURL) > 0 && pkgURL[0] == '/' {
		// absolute path on the same host
		if i := len(updateURL); i > 8 {
			if j := indexOf(updateURL, "/", 8); j >= 0 {
				pkgURL = updateURL[:j] + pkgURL
			}
		}
	}
	pkgRaw, err := httpGetBytes(pkgURL, 8<<20)
	if err != nil {
		return "", "", fmt.Errorf("script package: %w", err)
	}
	sum := sha256.Sum256(pkgRaw)
	if hex.EncodeToString(sum[:]) != ch.SHA256 {
		return "", "", fmt.Errorf("script package: sha256 mismatch")
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, pkgRaw, 0o644); err != nil {
		return "", "", err
	}
	key, err := script.ProjectPackageKey(tmp, name)
	if err != nil {
		os.Remove(tmp)
		return "", "", fmt.Errorf("script package: signature: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return "", "", err
	}
	return path, key, nil
}

func indexOf(s, sub string, from int) int {
	for i := from; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
