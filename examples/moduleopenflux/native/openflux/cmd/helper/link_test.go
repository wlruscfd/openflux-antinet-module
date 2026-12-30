// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/p1neappleXpress/OpenFlux/transport"
)

func importLink(t *testing.T, payload map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	return "openflux://import?data=" + base64.RawURLEncoding.EncodeToString(raw)
}

func TestImportLinkCarriesEveryServerTransport(t *testing.T) {
	for _, tr := range []string{"mailru", "mts", "telemost", "cupsonline", "ktalk", "dion", "script", "bitrix", "pruffme", "bitrix-call"} {
		t.Run(tr, func(t *testing.T) {
			l, err := parseOpenFluxLink(importLink(t, map[string]any{
				"name": "key-1", "mode": "key", "control_url": "https://203.0.113.5",
				"key_token": "tok-abc", "doc_url": "https://example.test/doc", "transport": tr,
				"e2e_encryption": true,
			}))
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if l.Transport != tr || l.URL != "https://example.test/doc" {
				t.Fatalf("got %+v", l)
			}
			if !l.E2E || l.KeyToken != "tok-abc" {
				t.Fatalf("e2e/key lost on import: %+v", l)
			}
			if l.Name != "key-1" {
				t.Fatalf("name = %q", l.Name)
			}
		})
	}
}

func TestImportLinkDefaultsToDionAndKeepsE2EOff(t *testing.T) {
	l, err := parseOpenFluxLink(importLink(t, map[string]any{"doc_url": "https://dion.vc/event/test", "key_token": "k"}))
	if err != nil {
		t.Fatal(err)
	}
	if l.Transport != transportDion || l.E2E {
		t.Fatalf("got %+v", l)
	}
}

func TestRemovedTransportsAreRejected(t *testing.T) {
	for _, tr := range []string{"yandex", "vyandex", "volga", "boards", "oneme", "max", "yandex_multistream", "multistream", "direct"} {
		t.Run(tr, func(t *testing.T) {
			if _, err := parseOpenFluxLink(importLink(t, map[string]any{
				"transport": tr, "doc_url": "https://example.test/doc",
				"doc_urls": []string{"https://a.test/1", "https://b.test/2"},
				"token":    "t", "uid": 42,
			})); err == nil {
				t.Fatalf("import transport %q must be rejected", tr)
			}
			if _, err := parseOpenFluxLink("openflux://" + tr + "?url=https%3A%2F%2Fexample.test%2Fdoc"); err == nil {
				t.Fatalf("plain link transport %q must be rejected", tr)
			}
		})
	}
	if _, err := parseOpenFluxLink("openflux://?url=https%3A%2F%2Fexample.test%2Fdoc"); err == nil {
		t.Fatal("empty transport must be rejected")
	}
}

func TestImportLinkRejectsBrokenInput(t *testing.T) {
	for name, link := range map[string]string{
		"no doc_url":        importLink(t, map[string]any{"transport": "mts"}),
		"unknown transport": importLink(t, map[string]any{"transport": "carrier-pigeon", "doc_url": "x"}),
		"bad base64":        "openflux://import?data=***",
		"foreign scheme":    "https://example.test",
		"empty":             "",
	} {
		if _, err := parseOpenFluxLink(link); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestPlainLinkForms(t *testing.T) {
	l, err := parseOpenFluxLink("openflux://mailru?url=https%3A%2F%2Fcloud.mail.ru%2Fpublic%2Fx&key=tk&e2e=1#My%20doc")
	if err != nil {
		t.Fatal(err)
	}
	if l.Transport != transportMailru || l.URL != "https://cloud.mail.ru/public/x" || !l.E2E || l.KeyToken != "tk" || l.Name != "My doc" {
		t.Fatalf("got %+v", l)
	}

	for name, raw := range map[string]string{
		transportMTS:        "openflux://mts?url=https%3A%2F%2Fmts-link.example%2Fboard%2F1",
		transportTelemost:   "openflux://telemost?url=https%3A%2F%2Ftelemost.yandex.ru%2Fj%2F1",
		transportCups:       "openflux://cupsonline?url=WyJhIl0",
		transportKtalk:      "openflux://ktalk?url=https%3A%2F%2Fexample.ktalk.ru%2Froom",
		transportDion:       "openflux://dion?url=https%3A%2F%2Fdion.vc%2Fevent%2Ftest",
		transportScript:     "openflux://script?url=https%3A%2F%2Fexample.test%2Fboard%2F1",
		transportBitrix:     "openflux://bitrix?url=https%3A%2F%2Fportal.example%2Fboard%2F1",
		transportPruffme:    "openflux://pruffme?url=https%3A%2F%2Fapp.pruffme.com%2Fboard%2F1",
		transportBitrixCall: "openflux://bitrix-call?url=https%3A%2F%2Fportal.example%2Fvideo%2F1",
	} {
		parsed, perr := parseOpenFluxLink(raw)
		if perr != nil || parsed.Transport != name || parsed.URL == "" {
			t.Fatalf("%s: %+v err=%v", name, parsed, perr)
		}
	}
	if _, err := parseOpenFluxLink("openflux://dion"); err == nil {
		t.Fatal("dion without url must be rejected")
	}
}

func TestSummarizeAndNormalize(t *testing.T) {
	got := strings.Split(moduleCall("summarize", importLink(t, map[string]any{"name": "Home", "doc_url": "https://mts-link.example/board/1", "transport": "mts"})), "\n")
	if len(got) != 4 || got[0] != "Home" || got[1] != "mts-link.example" || got[2] == "" || got[3] == "" {
		t.Fatalf("summarize = %q", got)
	}
	if moduleCall("summarize", "garbage") != "\n" {
		t.Fatal("garbage must give two empty lines")
	}

	norm := moduleCall("normalize", `{"transport":"mailru","doc_url":"https://cloud.mail.ru/public/x","key_token":"k","e2e_encryption":true,"name":"N"}`)
	l, err := parseOpenFluxLink(norm)
	if err != nil {
		t.Fatalf("normalized link %q does not parse: %v", norm, err)
	}
	if l.Transport != transportMailru || l.KeyToken != "k" || !l.E2E || l.Name != "N" {
		t.Fatalf("normalize lost data: %+v", l)
	}
	if moduleCall("normalize", `{"transport":"mailru"}`) != "" {
		t.Fatal("a JSON without a doc url must not normalize")
	}
	if moduleCall("normalize", `{"transport":"yandex","doc_url":"https://example.test/doc"}`) != "" {
		t.Fatal("a removed transport must not normalize")
	}
}

func TestBuildTransportShapes(t *testing.T) {
	cfg := transport.DefaultConfig()
	doc := "https://example.test/doc"

	cases := []struct {
		name  string
		link  openFluxLink
		check func(t *testing.T, b builtTransport)
	}{
		{"mailru", openFluxLink{Transport: transportMailru, URL: doc}, nil},
		{"mts e2e", openFluxLink{Transport: transportMTS, URL: doc, KeyToken: "k", E2E: true}, nil},
		{"telemost", openFluxLink{Transport: transportTelemost, URL: "https://telemost.yandex.ru/j/1"}, nil},
		{"cupsonline", openFluxLink{Transport: transportCups, URL: "WyJhIl0"}, nil},
		{"ktalk", openFluxLink{Transport: transportKtalk, URL: "https://example.ktalk.ru/room"}, func(t *testing.T, b builtTransport) {
			if _, ok := b.trans.(*transport.BatchedTransport); !ok {
				t.Fatalf("ktalk must be batched, got %T", b.trans)
			}
		}},
		{"dion", openFluxLink{Transport: transportDion, URL: "https://dion.vc/event/test"}, func(t *testing.T, b builtTransport) {
			if _, ok := b.trans.(*transport.BatchedTransport); !ok {
				t.Fatalf("dion must be batched, got %T", b.trans)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b, err := buildTransport(tc.link, cfg, "")
			if err != nil {
				t.Fatal(err)
			}
			if b.trans == nil || b.handover == nil {
				t.Fatalf("incomplete: %+v", b)
			}
			if tc.check != nil {
				tc.check(t, b)
			}
		})
	}

	for _, tr := range []string{"nope", "yandex", "volga", "boards", "oneme", "yandex_multistream", "direct"} {
		if _, err := buildTransport(openFluxLink{Transport: tr, URL: doc}, cfg, ""); err == nil || !strings.Contains(err.Error(), "unsupported") {
			t.Fatalf("%s must be rejected as unsupported, got %v", tr, err)
		}
	}
	for _, tr := range []string{transportKtalk, transportDion, transportBitrix, transportPruffme} {
		if _, err := buildTransport(openFluxLink{Transport: tr, URL: doc, E2E: true, KeyToken: "k"}, cfg, ""); err == nil || !strings.Contains(err.Error(), "e2e_encryption") {
			t.Fatalf("%s accepted e2e: %v", tr, err)
		}
	}
}

func TestE2EOnlyWhenKeyPresent(t *testing.T) {
	cfg := transport.DefaultConfig()
	b, err := buildTransport(openFluxLink{Transport: transportMailru, URL: "https://x.test/d", E2E: true}, cfg, "")
	if err != nil {
		t.Fatal(err)
	}
	plain, err := buildTransport(openFluxLink{Transport: transportMailru, URL: "https://x.test/d"}, cfg, "")
	if err != nil {
		t.Fatal(err)
	}
	if typeName(b.trans) != typeName(plain.trans) {
		t.Fatalf("e2e without a key token must degrade to the plain stack: %s vs %s", typeName(b.trans), typeName(plain.trans))
	}
}

func typeName(v any) string { return fmt.Sprintf("%T", v) }

func TestSummarizeSessionAndAccount(t *testing.T) {
	line := func(payload map[string]any) []string {
		return strings.Split(moduleCall("summarize", importLink(t, payload)), "\n")
	}
	a := line(map[string]any{"name": "A", "transport": "mailru", "doc_url": "https://cloud.mail.ru/public/x", "key_token": "k1", "e2e_encryption": true})
	b := line(map[string]any{"name": "B", "transport": "mailru", "doc_url": "https://cloud.mail.ru/public/x", "key_token": "k1", "e2e_encryption": true})
	other := line(map[string]any{"name": "A", "transport": "mailru", "doc_url": "https://cloud.mail.ru/public/y", "key_token": "k1", "e2e_encryption": true})
	rekeyed := line(map[string]any{"name": "A", "transport": "mailru", "doc_url": "https://cloud.mail.ru/public/x", "key_token": "k2", "e2e_encryption": true})

	if a[2] != b[2] || a[3] != b[3] {
		t.Fatalf("a rename must not change session/account: %v vs %v", a, b)
	}
	if a[3] == other[3] || a[2] == other[2] {
		t.Fatal("a different document is a different account and session")
	}
	if a[3] != rekeyed[3] || a[2] == rekeyed[2] {
		t.Fatal("same document with another key: same account, different session")
	}
	for _, field := range a[2:] {
		if strings.Contains(field, "k1") {
			t.Fatal("the key token must not leak into the summary")
		}
	}
}
