package scan

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"

	"github.com/teemow/patty/internal/detect"
	"github.com/teemow/patty/internal/detect/github"
	"github.com/teemow/patty/internal/source"
)

// TestRunVerifiesEachCredentialOnce checks that a credential found in
// several targets of one run, a repository, a repository with its working
// tree and a plain directory, is sent to its provider once, that every
// target reports the answer, that the next run asks again, and that
// revoking still asks the provider afterwards.
func TestRunVerifiesEachCredentialOnce(t *testing.T) {
	var (
		mu      sync.Mutex
		checks  int
		revoked bool
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/user":
			checks++
			if revoked {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"login":"patty"}`))
		case "/credentials/revoke":
			revoked = true
			w.WriteHeader(http.StatusAccepted)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
	}))
	t.Cleanup(srv.Close)
	asked := func() int {
		mu.Lock()
		defer mu.Unlock()
		return checks
	}
	registry := detect.NewRegistry(&github.Provider{BaseURL: srv.URL, Client: srv.Client()})

	leaked := token("ghp_", trackedRandom)
	repo := func() string {
		dir := t.TempDir()
		git(t, dir, "init", "-q", "-b", "main")
		write(t, filepath.Join(dir, "deploy.sh"), "curl -H 'Authorization: token "+leaked+"'\n")
		git(t, dir, "add", ".")
		git(t, dir, "commit", "-q", "-m", "add deploy script")
		return dir
	}
	api, web, downloads := repo(), repo(), t.TempDir()
	write(t, filepath.Join(downloads, ".env"), "GITHUB_TOKEN="+leaked+"\n")
	targets := []source.Target{{Display: "api", Local: api}, {Display: "web", Local: web, Dir: web}, {Display: "downloads", Dir: downloads}}

	ctx := context.Background()
	opts := RunOptions{Options: Options{Providers: registry, Workers: 1, Verify: true}, Parallel: len(targets)}
	var results []Result
	for run := 1; run <= 2; run++ {
		results = Run(ctx, targets, opts, nil)
		for _, r := range results {
			if r.Err != nil || len(r.Findings) != 1 || !r.Findings[0].Active() || r.Findings[0].Verification.Detail != "user patty" {
				t.Fatalf("run %d, %s: %+v", run, r.Target, r)
			}
		}
		if got := asked(); got != run {
			t.Fatalf("after run %d the provider was asked %d times, want once per run", run, got)
		}
	}

	done, err := Revoke(ctx, results, Revocable(results, registry), registry)
	if err != nil || done != 1 {
		t.Fatalf("revoke: done=%d err=%v", done, err)
	}
	if got := asked(); got != 3 {
		t.Fatalf("the provider was asked %d times, want once more after revoking", got)
	}
	for _, r := range results {
		if f := r.Findings[0]; f.Revocation != RevocationDone || !f.Revoked() {
			t.Fatalf("%s after revoking: %+v", r.Target, f)
		}
	}
}

// TestVerdictsAskPerQuestion checks what counts as the same question: the
// token as Verify is handed it, companion secret included, which is where
// Verify finds a key's secret half or the instances a token was bound to;
// the attribution, which differs with where the credential was found, does
// not count.
func TestVerdictsAskPerQuestion(t *testing.T) {
	p := &askCounter{}
	registry := detect.NewRegistry(p)
	m := newVerdicts()
	ctx := context.Background()
	for _, tok := range []detect.Token{
		{Kind: "counted", Value: "key", Secret: "one"},
		{Kind: "counted", Value: "key", Secret: "one", Attribution: "in Secret default/app, key token"},
		{Kind: "counted", Value: "key", Secret: "two"},
		{Kind: "counted", Value: "other", Secret: "one"},
		{Kind: "counted", Value: "key", Secret: "one"},
	} {
		if v := m.verify(ctx, registry, tok); v.Status != detect.StatusUnknown {
			t.Fatalf("%+v: %+v", tok, v)
		}
	}
	if p.asked != 3 {
		t.Fatalf("asked %d times, want 3", p.asked)
	}
	var none *verdicts
	none.verify(ctx, registry, detect.Token{Kind: "counted", Value: "key"})
	none.verify(ctx, registry, detect.Token{Kind: "counted", Value: "key"})
	if p.asked != 5 {
		t.Fatalf("without a run's verdicts every call asks: %d", p.asked)
	}
}

// askCounter is a provider that counts the questions it is asked and
// answers each with unknown, which a run keeps like any other answer.
type askCounter struct{ asked int }

func (*askCounter) Name() string { return "counter" }
func (*askCounter) Kinds() []detect.KindInfo {
	return []detect.KindInfo{{Kind: "counted", Description: "counted credential"}}
}
func (*askCounter) Find([]byte) []detect.Token        { return nil }
func (*askCounter) LocalSources() detect.LocalSources { return detect.LocalSources{} }
func (p *askCounter) Verify(context.Context, detect.Token) detect.Verification {
	p.asked++
	return detect.Verification{Status: detect.StatusUnknown, Detail: "rate limited"}
}
