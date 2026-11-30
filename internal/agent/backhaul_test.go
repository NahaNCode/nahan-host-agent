package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestBackhaulRequiresOptInAndReportsObservedRevision(t *testing.T) {
	const id = "2cd79c6a-8820-41de-9a8e-d207da384d47"
	token := strings.Repeat("a", 64)
	credential := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(credential, []byte(token), 0600); err != nil {
		t.Fatal(err)
	}
	var seen atomic.Bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			t.Error("missing host authentication")
		}
		switch r.Method + " " + r.URL.Path {
		case "GET /core/v1/hosts/" + id + "/backhaul":
			if seen.Load() {
				http.Error(w, "unavailable", http.StatusServiceUnavailable)
				return
			}
			active := true
			json.NewEncoder(w).Encode([]backhaulDesired{
				{ID: id, Revision: 7, Role: "dialer", Active: &active, Address: "192.0.2.12", Port: 38443},
			})
		case "POST /core/v1/hosts/" + id + "/backhaul/" + id + "/observation":
			var report backhaulObservation
			if err := json.NewDecoder(r.Body).Decode(&report); err != nil || report.Revision != 7 || report.State != "unstaged" {
				t.Errorf("wrong observation: %+v; %v", report, err)
			}
			seen.Store(true)
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	client := &Client{
		Config: Config{Panel: server.URL, ID: id, TokenFile: credential},
		HTTP: &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
			t.Error("public route used despite explicit private control routes")
			return nil, context.Canceled
		})},
		directHTTP: []*http.Client{server.Client()},
	}
	calls := 0
	apply := func(_ context.Context, desired backhaulDesired) backhaulObservation {
		calls++
		if desired.Role != "dialer" || desired.Active == nil || !*desired.Active {
			t.Fatalf("wrong desired state: %+v", desired)
		}
		return backhaulObservation{State: "unstaged"}
	}
	if err := client.reconcileBackhaul(context.Background(), apply); err != nil || calls != 0 || seen.Load() {
		t.Fatal("disabled reconciliation made changes")
	}
	client.Config.ManageBackhaul = true
	if err := client.reconcileBackhaul(context.Background(), apply); err != nil || calls != 1 || !seen.Load() {
		t.Fatalf("expected a single reported observation, got %v", err)
	}
	if err := client.reconcileBackhaul(context.Background(), apply); err == nil || calls != 1 {
		t.Fatal("unavailable manifest triggered apply")
	}
}

func TestBackhaulPrefersInstalledPython311(t *testing.T) {
	path := filepath.Join(t.TempDir(), "python3.11")
	stat := func(candidate string) (os.FileInfo, error) {
		if candidate != "/usr/bin/python3.11" {
			t.Fatalf("unexpected interpreter probe: %s", candidate)
		}
		return os.Stat(path)
	}
	if got := backhaulInterpreter(stat); got != "/usr/bin/python3" {
		t.Fatalf("missing versioned interpreter: got %s", got)
	}
	if err := os.WriteFile(path, nil, 0700); err != nil {
		t.Fatal(err)
	}
	if got := backhaulInterpreter(stat); got != "/usr/bin/python3.11" {
		t.Fatalf("existing versioned interpreter: got %s", got)
	}
}

func TestImportedBackhaulReportsOnlyLocalBindings(t *testing.T) {
	const host = "2cd79c6a-8820-41de-9a8e-d207da384d47"
	const imported = "2cd79c6a-8820-41de-9a8e-d207da384d48"
	unit := BackhaulUnit{Unit: "existing-provider.service", Role: "dialer", Endpoint: "192.0.2.12:38443"}
	credential := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(credential, []byte(strings.Repeat("a", 64)), 0600); err != nil {
		t.Fatal(err)
	}
	var posted atomic.Bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/core/v1/hosts/"+host+"/backhaul/"+imported+"/observation" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer "+strings.Repeat("a", 64) {
			t.Error("missing host authentication")
		}
		var report backhaulObservation
		if err := json.NewDecoder(r.Body).Decode(&report); err != nil ||
			report.State != "active" || report.Role != unit.Role || report.Endpoint != unit.Endpoint ||
			report.Revision != 0 || report.PairFingerprint != "" || report.ControlConnected == nil || *report.ControlConnected {
			t.Errorf("invalid report: %+v, %v", report, err)
		}
		posted.Store(true)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	c := &Client{Config: Config{Panel: server.URL, ID: host, TokenFile: credential,
		ObserveBackhaul: map[string]BackhaulUnit{imported: unit, "invalid-id": unit}}, HTTP: server.Client()}
	calls := 0
	err := c.reportImportedBackhaul(context.Background(), func(_ context.Context, binding BackhaulUnit) backhaulObservation {
		calls++
		if binding != unit {
			t.Fatalf("unexpected local binding: %+v", binding)
		}
		connected := false
		return backhaulObservation{State: "active", ControlConnected: &connected}
	})
	if err == nil || !posted.Load() || calls != 1 {
		t.Fatalf("valid import must report while invalid binding is rejected: %d, %v", calls, err)
	}
	if err := c.reconcileBackhaul(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
}
