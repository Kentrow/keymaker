// Copyright 2026 Kentrow
// SPDX-License-Identifier: Apache-2.0

package catalog

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

type fakeClient struct {
	index   func(ctx context.Context, root string) ([]byte, error)
	schemas map[string][]byte
	failOn  string
}

func (f *fakeClient) Index(ctx context.Context, root string) ([]byte, error) {
	return f.index(ctx, root)
}

func (f *fakeClient) Schema(ctx context.Context, path string) ([]byte, error) {
	if path == f.failOn {
		return nil, errors.New("upstream refused")
	}
	document, ok := f.schemas[path]
	if !ok {
		return nil, errors.New("no such schema")
	}
	return document, nil
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// twoVersionClient publishes two branches in the first version of the API, and two in the
// second: one of its own, and one the first version has too.
func twoVersionClient(t *testing.T) *fakeClient {
	t.Helper()
	return &fakeClient{
		index: func(_ context.Context, root string) ([]byte, error) {
			if root == "/v2/" {
				return []byte(`{"apis":[{"path":"/dedicated/cluster"},{"path":"/iam"}]}`), nil
			}
			return []byte(`{"apis":[{"path":"/auth"},{"path":"/dedicated/cluster"}]}`), nil
		},
		schemas: map[string][]byte{
			"/auth.json":              fixture(t, "auth.json"),
			"/dedicated/cluster.json": fixture(t, "dedicated-cluster.json"),
			"/v2/iam.json":            []byte(`{"apis":[{"path":"/iam/policy","operations":[{"httpMethod":"POST","description":"Create a policy"}]}]}`),
			"/v2/dedicated/cluster.json": []byte(`{"apis":[{"path":"/dedicated/cluster","operations":[
				{"httpMethod":"GET","description":"As the second version words it"},
				{"httpMethod":"PATCH","description":"Only in the second version"}]}]}`),
		},
	}
}

func staleSnapshot() Snapshot {
	return Snapshot{
		Routes: []Route{{Path: "/me", Operations: []Operation{{Method: "GET"}}}},
		Taken:  time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC),
	}
}

func TestARefreshReplacesTheSnapshotWithEveryBranch(t *testing.T) {
	remote := NewRemote(twoVersionClient(t), staleSnapshot(), discardLogger())

	if err := remote.Refresh(t.Context()); err != nil {
		t.Fatalf("Refresh: %v", err)
	}

	got := remote.Current(t.Context())
	if !got.Live {
		t.Error("the catalogue is not reported as live after a successful refresh")
	}
	if len(got.Routes) != 15 {
		t.Fatalf("routes = %d, want 15 across the three branches", len(got.Routes))
	}
	if got.Routes[0].Path != "/auth/credential" {
		t.Errorf("first route = %q, want the catalogue ordered by path", got.Routes[0].Path)
	}
	if want := []string{"/auth", "/dedicated/cluster", "/iam"}; !slices.Equal(got.Branches, want) {
		t.Errorf("branches = %v, want %v, the shared one listed once", got.Branches, want)
	}
	if got.Taken.Before(staleSnapshot().Taken) {
		t.Error("the refresh kept the date of the snapshot it replaced")
	}
}

func TestEachRouteNamesTheVersionsThatPublishIt(t *testing.T) {
	got, err := Fetch(t.Context(), twoVersionClient(t))
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}

	versions := map[string][]string{}
	for _, route := range got.Routes {
		versions[route.Path] = route.Versions
	}
	for path, want := range map[string][]string{
		"/auth/credential":   {V1},
		"/dedicated/cluster": {V1, V2},
		"/iam/policy":        {V2},
	} {
		if !slices.Equal(versions[path], want) {
			t.Errorf("versions of %s = %v, want %v", path, versions[path], want)
		}
	}
}

// The catalogue is the whole API or none of it, whichever version the missing document
// belongs to.
func TestABranchThatFailsLeavesTheSnapshotInPlace(t *testing.T) {
	for _, document := range []string{"/dedicated/cluster.json", "/v2/iam.json"} {
		t.Run(document, func(t *testing.T) {
			client := twoVersionClient(t)
			client.failOn = document
			keepsTheSnapshot(t, client)
		})
	}
}

func TestAVersionWhoseIndexFailsLeavesTheSnapshotInPlace(t *testing.T) {
	for _, failing := range []string{"/", "/v2/"} {
		t.Run(failing, func(t *testing.T) {
			client := twoVersionClient(t)
			working := client.index
			client.index = func(ctx context.Context, root string) ([]byte, error) {
				if root == failing {
					return nil, errors.New("upstream refused")
				}
				return working(ctx, root)
			}
			keepsTheSnapshot(t, client)
		})
	}
}

func keepsTheSnapshot(t *testing.T, client *fakeClient) {
	t.Helper()
	remote := NewRemote(client, staleSnapshot(), discardLogger())

	if err := remote.Refresh(t.Context()); err == nil {
		t.Fatal("expected an error, got none")
	}

	got := remote.Current(t.Context())
	if got.Live {
		t.Error("a half-fetched catalogue was published as live")
	}
	if len(got.Routes) != 1 || got.Routes[0].Path != "/me" {
		t.Errorf("routes = %+v, want the snapshot untouched", got.Routes)
	}
}

func TestAnUnreadableIndexLeavesTheSnapshotInPlace(t *testing.T) {
	remote := NewRemote(&fakeClient{
		index: func(context.Context, string) ([]byte, error) { return nil, errors.New("unreachable") },
	}, staleSnapshot(), discardLogger())

	if err := remote.Refresh(t.Context()); err == nil {
		t.Fatal("expected an error, got none")
	}
	if remote.Current(t.Context()).Live {
		t.Error("the snapshot was reported as live")
	}
}

func TestASnapshotIsNeverReportedAsLive(t *testing.T) {
	stale := staleSnapshot()
	stale.Live = true

	remote := NewRemote(twoVersionClient(t), stale, discardLogger())
	if remote.current.Live {
		t.Error("a fallback claiming to be live was taken at its word")
	}
}

func TestARequestArrivingBeforeTheFirstRefreshWaitsForIt(t *testing.T) {
	release := make(chan struct{})
	client := twoVersionClient(t)
	held := client.index
	client.index = func(ctx context.Context, root string) ([]byte, error) {
		<-release
		return held(ctx, root)
	}
	remote := NewRemote(client, staleSnapshot(), discardLogger())

	answered := make(chan Snapshot, 1)
	go func() { answered <- remote.Current(t.Context()) }()

	go func() {
		if err := remote.Refresh(t.Context()); err != nil {
			t.Errorf("Refresh: %v", err)
		}
	}()

	select {
	case got := <-answered:
		t.Fatalf("Current answered before the refresh finished, with %d routes", len(got.Routes))
	case <-time.After(50 * time.Millisecond):
	}

	close(release)
	if got := <-answered; !got.Live {
		t.Error("Current waited for the refresh and still answered from the snapshot")
	}
}

func TestARequestIsNotHeldBeyondItsOwnDeadline(t *testing.T) {
	remote := NewRemote(twoVersionClient(t), staleSnapshot(), discardLogger())

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	got := remote.Current(ctx)
	if got.Live || len(got.Routes) != 1 {
		t.Errorf("snapshot = %+v, want the fallback returned at once", got)
	}
}

// The startup refresh can outlast what the server keeps a request open for. A request
// gets the snapshot after a bounded wait rather than a timeout with nothing.
func TestARequestIsNotHeldBeyondTheFirstRefreshWait(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	client := twoVersionClient(t)
	client.index = func(context.Context, string) ([]byte, error) {
		<-release
		return nil, errors.New("released")
	}
	remote := NewRemote(client, staleSnapshot(), discardLogger())
	remote.wait = 20 * time.Millisecond
	go func() { _ = remote.Refresh(t.Context()) }()

	started := time.Now()
	got := remote.Current(t.Context())
	if got.Live || len(got.Routes) != 1 {
		t.Errorf("snapshot = %+v, want the fallback", got)
	}
	if waited := time.Since(started); waited > time.Second {
		t.Errorf("Current waited %v, want it bounded by the first refresh wait", waited)
	}
}

// A container often starts before its network is usable. A refresh that fails at that
// moment is tried again, and the live catalogue replaces the snapshot once one succeeds.
func TestAFailedRefreshIsRetriedUntilOneSucceeds(t *testing.T) {
	client := twoVersionClient(t)
	working := client.index
	var calls atomic.Int32
	client.index = func(ctx context.Context, root string) ([]byte, error) {
		if root == "/" && calls.Add(1) < 3 {
			return nil, errors.New("network not ready")
		}
		return working(ctx, root)
	}
	remote := NewRemote(client, staleSnapshot(), discardLogger())
	remote.delays = []time.Duration{time.Millisecond}

	remote.RefreshInBackground(t.Context())

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if remote.Current(t.Context()).Live {
			if got := calls.Load(); got != 3 {
				t.Errorf("index calls = %d, want 3", got)
			}
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("the catalogue never became live after %d attempts", calls.Load())
}

func TestRefreshingWhileTheCatalogueIsReadIsSafe(t *testing.T) {
	remote := NewRemote(twoVersionClient(t), staleSnapshot(), discardLogger())

	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 20 {
			remote.Current(t.Context())
		}
	}()
	for range 5 {
		if err := remote.Refresh(t.Context()); err != nil {
			t.Errorf("Refresh: %v", err)
		}
	}
	<-done
}
