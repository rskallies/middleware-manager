package services

import (
	"testing"

	"github.com/hhftechnology/middleware-manager/models"
)

func TestConfigManagerEnsureDefaults(t *testing.T) {
	cm := newTestConfigManager(t)

	if err := cm.EnsureDefaultDataSources("http://pangolin.local", "http://traefik.local"); err != nil {
		t.Fatalf("ensure defaults failed: %v", err)
	}

	sources := cm.GetDataSources()
	if len(sources) < 2 {
		t.Fatalf("expected default data sources to be present, got %d", len(sources))
	}

	if ds := cm.GetActiveSourceName(); ds != "pangolin" {
		t.Fatalf("expected pangolin to remain active, got %s", ds)
	}

	pangolin := sources["pangolin"]
	if pangolin.Type != models.PangolinAPI {
		t.Fatalf("expected pangolin type set, got %s", pangolin.Type)
	}
}

func TestConfigManagerSetActiveDataSource(t *testing.T) {
	cm := newTestConfigManager(t)
	if err := cm.SetActiveDataSource("traefik"); err != nil {
		t.Fatalf("set active failed: %v", err)
	}
	if cm.GetActiveSourceName() != "traefik" {
		t.Fatalf("expected active source to update to traefik")
	}

	if err := cm.SetActiveDataSource("unknown"); err == nil {
		t.Fatalf("expected error for unknown data source")
	}
}

func TestConfigManagerUpdateDataSourcePreservesSecrets(t *testing.T) {
	cm := newTestConfigManager(t)

	ds, _ := cm.GetDataSource("pangolin")
	ds.URL = "http://127.0.0.1:1" // unreachable; the connection test only logs
	ds.BearerToken = "tok"
	ds.BasicAuth.Username = "admin"
	ds.BasicAuth.Password = "secret"
	if err := cm.UpdateDataSource("pangolin", ds); err != nil {
		t.Fatalf("UpdateDataSource: %v", err)
	}

	// Simulate the UI saving the form: masked password, no token field
	update := ds
	update.BearerToken = ""
	update.BasicAuth.Password = models.MaskedSecret
	if err := cm.UpdateDataSource("pangolin", update); err != nil {
		t.Fatalf("UpdateDataSource: %v", err)
	}

	got, _ := cm.GetDataSource("pangolin")
	if got.BearerToken != "tok" || got.BasicAuth.Password != "secret" {
		t.Errorf("secrets not preserved: token %q password %q", got.BearerToken, got.BasicAuth.Password)
	}
}
