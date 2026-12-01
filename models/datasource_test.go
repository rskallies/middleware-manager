package models

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestFormatBasicAuth(t *testing.T) {
	t.Run("masks non-empty password", func(t *testing.T) {
		dc := DataSourceConfig{}
		dc.BasicAuth.Username = "admin"
		dc.BasicAuth.Password = "secret123"

		dc.FormatBasicAuth()

		if dc.BasicAuth.Password != "••••••••" {
			t.Errorf("password = %q, want masked", dc.BasicAuth.Password)
		}
		if dc.BasicAuth.Username != "admin" {
			t.Errorf("username should be unchanged, got %q", dc.BasicAuth.Username)
		}
	})

	t.Run("no-op on empty password", func(t *testing.T) {
		dc := DataSourceConfig{}
		dc.BasicAuth.Username = "admin"
		dc.BasicAuth.Password = ""

		dc.FormatBasicAuth()

		if dc.BasicAuth.Password != "" {
			t.Errorf("empty password should remain empty, got %q", dc.BasicAuth.Password)
		}
	})
}

func TestJoinTLSDomains(t *testing.T) {
	tests := []struct {
		name     string
		domains  []TraefikTLSDomain
		expected string
	}{
		{
			name:     "single domain",
			domains:  []TraefikTLSDomain{{Main: "example.com"}},
			expected: "example.com",
		},
		{
			name:     "domain with SANs",
			domains:  []TraefikTLSDomain{{Main: "example.com", Sans: []string{"www.example.com", "api.example.com"}}},
			expected: "example.com,www.example.com,api.example.com",
		},
		{
			name: "multiple domains",
			domains: []TraefikTLSDomain{
				{Main: "a.com"},
				{Main: "b.com"},
			},
			expected: "a.com,b.com",
		},
		{
			name:     "empty slice",
			domains:  []TraefikTLSDomain{},
			expected: "",
		},
		{
			name:     "domain with empty Main",
			domains:  []TraefikTLSDomain{{Main: "", Sans: []string{"alt.com"}}},
			expected: "alt.com",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := JoinTLSDomains(tt.domains)
			if got != tt.expected {
				t.Errorf("JoinTLSDomains() = %q, want %q", got, tt.expected)
			}
		})
	}
}

func TestApplyAuth(t *testing.T) {
	newReq := func() *http.Request { return httptest.NewRequest(http.MethodGet, "http://x/traefik-config", nil) }

	t.Run("bearer token takes precedence over basic auth", func(t *testing.T) {
		dc := DataSourceConfig{BearerToken: "tok"}
		dc.BasicAuth.Username = "admin"
		dc.BasicAuth.Password = "secret"
		req := newReq()
		dc.ApplyAuth(req)
		if got := req.Header.Get("Authorization"); got != "Bearer tok" {
			t.Errorf("Authorization = %q, want %q", got, "Bearer tok")
		}
	})

	t.Run("basic auth when no bearer token", func(t *testing.T) {
		dc := DataSourceConfig{}
		dc.BasicAuth.Username = "admin"
		dc.BasicAuth.Password = "secret"
		req := newReq()
		dc.ApplyAuth(req)
		if u, p, ok := req.BasicAuth(); !ok || u != "admin" || p != "secret" {
			t.Errorf("BasicAuth() = %q, %q, %v", u, p, ok)
		}
	})

	t.Run("no credentials", func(t *testing.T) {
		req := newReq()
		DataSourceConfig{}.ApplyAuth(req)
		if got := req.Header.Get("Authorization"); got != "" {
			t.Errorf("Authorization = %q, want empty", got)
		}
	})
}

func TestFormatBasicAuthMasksBearerToken(t *testing.T) {
	dc := DataSourceConfig{BearerToken: "tok"}
	dc.FormatBasicAuth()
	if dc.BearerToken != MaskedSecret {
		t.Errorf("BearerToken = %q, want masked", dc.BearerToken)
	}
}

func TestPreserveSecrets(t *testing.T) {
	existing := DataSourceConfig{BearerToken: "tok"}
	existing.BasicAuth.Password = "secret"

	t.Run("masked or missing values keep stored secrets", func(t *testing.T) {
		dc := DataSourceConfig{}
		dc.BasicAuth.Password = MaskedSecret
		dc.PreserveSecrets(existing)
		if dc.BasicAuth.Password != "secret" || dc.BearerToken != "tok" {
			t.Errorf("got password %q token %q", dc.BasicAuth.Password, dc.BearerToken)
		}
		dc = DataSourceConfig{BearerToken: MaskedSecret}
		dc.PreserveSecrets(existing)
		if dc.BearerToken != "tok" {
			t.Errorf("masked token not restored, got %q", dc.BearerToken)
		}
	})

	t.Run("new values replace stored secrets", func(t *testing.T) {
		dc := DataSourceConfig{BearerToken: "new"}
		dc.BasicAuth.Password = "newpass"
		dc.PreserveSecrets(existing)
		if dc.BasicAuth.Password != "newpass" || dc.BearerToken != "new" {
			t.Errorf("got password %q token %q", dc.BasicAuth.Password, dc.BearerToken)
		}
	})
}
