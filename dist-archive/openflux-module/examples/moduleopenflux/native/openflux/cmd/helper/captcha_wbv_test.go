package main

import "testing"

func TestCookieHeader(t *testing.T) {
	tests := []struct {
		name string
		jar  map[string]string
		want string
	}{
		{"empty", map[string]string{}, ""},
		{"nil", nil, ""},
		{"single", map[string]string{"Session_id": "abc"}, "Session_id=abc"},
		{
			"sorted regardless of input order",
			map[string]string{"spravka": "1", "Session_id": "abc", "yandexuid": "2"},
			"Session_id=abc; spravka=1; yandexuid=2",
		},
		{
			"value with equals and spaces survives verbatim",
			map[string]string{"a": "x=y; z"},
			"a=x=y; z",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := cookieHeader(tc.jar); got != tc.want {
				t.Fatalf("cookieHeader() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestCookieHeaderStableAcrossCalls(t *testing.T) {
	jar := map[string]string{
		"spravka": "1", "Session_id": "abc", "yandexuid": "2", "z": "3", "m": "4",
	}
	first := cookieHeader(jar)
	for i := 0; i < 200; i++ {
		if got := cookieHeader(jar); got != first {
			t.Fatalf("порядок пар нестабилен: %q != %q", got, first)
		}
	}
}

func TestParseCaptchaMode(t *testing.T) {
	tests := []struct {
		raw  string
		want captchaMode
	}{
		{"", captchaAuto},
		{"auto", captchaAuto},
		{"wv", captchaWebviewOnly},
		{"webview", captchaWebviewOnly},
		{" WV ", captchaWebviewOnly},
		{"off", captchaOff},
		{"none", captchaOff},
		{"garbage", captchaAuto},
	}
	for _, tc := range tests {
		t.Run(tc.raw, func(t *testing.T) {
			if got := parseCaptchaMode(tc.raw); got != tc.want {
				t.Fatalf("parseCaptchaMode(%q) = %v, want %v", tc.raw, got, tc.want)
			}
		})
	}
}
