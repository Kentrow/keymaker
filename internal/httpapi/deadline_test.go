// Copyright 2026 Kentrow
// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/kentrow/keymaker/internal/credential"
)

// slowProvider takes its time over every change, as the API does for an account holding
// hundreds of keys, and gives up as soon as the request is cancelled.
type slowProvider struct {
	*fakeProvider
	pause time.Duration
}

func (p slowProvider) wait(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(p.pause):
		return nil
	}
}

func (p slowProvider) RevokeAgainst(ctx context.Context, current credential.Credential, id int64) error {
	if err := p.wait(ctx); err != nil {
		return err
	}
	return p.fakeProvider.RevokeAgainst(ctx, current, id)
}

func (p slowProvider) DeleteApplicationAgainst(ctx context.Context, credentials []credential.Credential, id int64) error {
	if err := p.wait(ctx); err != nil {
		return err
	}
	return p.fakeProvider.DeleteApplicationAgainst(ctx, credentials, id)
}

// mutateOverNetwork sends a mutation through a real server whose timeouts are shorter than the
// work: a recorder has no connection, so nothing would ever expire on it.
func mutateOverNetwork(t *testing.T, provider credential.Provider, target string, into any) {
	t.Helper()

	server := httptest.NewUnstartedServer(newTestServer(t, provider))
	server.Config.ReadTimeout = 100 * time.Millisecond
	server.Config.WriteTimeout = 200 * time.Millisecond
	server.Start()
	t.Cleanup(server.Close)

	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+target, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: testToken})
	req.Header.Set(csrfHeader, testCSRF)

	response, err := server.Client().Do(req)
	if err != nil {
		t.Fatalf("the work was done and its report lost: %v", err)
	}
	defer func() { _ = response.Body.Close() }()

	if response.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d", response.StatusCode, http.StatusOK)
	}
	if err := json.NewDecoder(response.Body).Decode(into); err != nil {
		t.Fatalf("decoding the report: %v", err)
	}
}

// A bulk revocation that outlasts the server timeouts still revokes the whole set and says
// what it did, rather than leaving the page to call the backend unreachable.
func TestALongSweepStillReportsWhatItRevoked(t *testing.T) {
	var report sweepResponse
	mutateOverNetwork(t, slowProvider{sweepFixture(), 200 * time.Millisecond}, "/api/credentials/inactive/revocations", &report)

	if len(report.Revoked) != 2 || len(report.Failed) != 0 {
		t.Errorf("revoked = %v and failed = %v, want both keys revoked", report.Revoked, report.Failed)
	}
}

func TestALongApplicationDeletionStillReportsWhatItDeleted(t *testing.T) {
	provider := &fakeProvider{
		applications: []credential.Application{{ID: 11}, {ID: 12}},
		appDeletable: func(credential.Credential, int64) bool { return true },
	}

	var report keylessSweepResponse
	mutateOverNetwork(t, slowProvider{provider, 200 * time.Millisecond}, "/api/applications/keyless/deletions", &report)

	if len(report.Deleted) != 2 || len(report.Failed) != 0 {
		t.Errorf("deleted = %v and failed = %v, want both applications deleted", report.Deleted, report.Failed)
	}
}
