package trustsync

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"

	"azugo.io/azugo"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/gmb-lib/go-authbyte/authclient"
)

// flakyDoer fails the first `failures` calls, then serves the bundle.
type flakyDoer struct {
	mu       sync.Mutex
	failures int
	calls    int
	served   chan struct{}
}

func (d *flakyDoer) DoService(context.Context, string, string, string, string, http.Header, []byte) (*authclient.BackgroundResponse, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.calls++
	if d.calls <= d.failures {
		return nil, errors.New("trust-anchor not ready")
	}
	if d.calls == d.failures+1 {
		close(d.served)
	}

	return resp(http.StatusOK, `"v1"`, bundle1), nil
}

func TestTaskRetriesTheFirstSyncWithAGrowingWait(t *testing.T) {
	const s = time.Second
	for name, tc := range map[string]struct {
		interval time.Duration
		want     []time.Duration
	}{
		"doubling to a minute":  {time.Hour, []time.Duration{s, 2 * s, 4 * s, 8 * s, 16 * s, 32 * s, 60 * s, 60 * s}},
		"short interval capped": {5 * s, []time.Duration{s, 2 * s, 4 * s, 5 * s, 5 * s, 5 * s, 5 * s, 5 * s}},
	} {
		t.Run(name, func(t *testing.T) {
			app := azugo.NewTestApp()
			core, logs := observer.New(zap.DebugLevel)
			if err := app.ReplaceLogger(zap.New(core)); err != nil {
				t.Fatal(err)
			}

			doer := &flakyDoer{failures: len(tc.want), served: make(chan struct{})}
			syncer := newSyncer(doer, t.TempDir())
			tk := NewTask(app.App, syncer, tc.interval).(*task)

			var (
				mu    sync.Mutex
				waits []time.Duration
			)
			tk.after = func(d time.Duration) <-chan time.Time {
				mu.Lock()
				defer mu.Unlock()
				waits = append(waits, d)
				ch := make(chan time.Time, 1)
				ch <- time.Now()

				return ch
			}

			if err := tk.Start(context.Background()); err != nil {
				t.Fatal(err)
			}
			defer tk.Stop()

			select {
			case <-doer.served:
			case <-time.After(5 * time.Second):
				t.Fatal("the first sync was never retried to success")
			}
			const done = "initial trust sync succeeded after retrying"
			for deadline := time.Now().Add(5 * time.Second); logs.FilterMessage(done).Len() == 0; {
				if time.Now().After(deadline) {
					t.Fatal("no line logged for the success")
				}
				time.Sleep(time.Millisecond)
			}

			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(waits, tc.want) {
				t.Errorf("waits = %v, want %v", waits, tc.want)
			}
			if n := logs.FilterLevelExact(zapcore.WarnLevel).Len(); n != 1 {
				t.Errorf("warnings = %d, want 1 for the whole outage", n)
			}
			if n := logs.FilterLevelExact(zapcore.ErrorLevel).Len(); n != 0 {
				t.Errorf("error lines = %d, want 0", n)
			}
		})
	}
}

func TestTaskStopEndsTheRetrying(t *testing.T) {
	app := azugo.NewTestApp()
	tk := NewTask(app.App, newSyncer(&stubDoer{err: errors.New("down")}, t.TempDir()), time.Hour).(*task)
	never := make(chan time.Time)
	tk.after = func(time.Duration) <-chan time.Time { return never }

	stop := make(chan struct{})
	ended := make(chan bool, 1)
	go func() { ended <- tk.retryUntilSynced(context.Background(), stop) }()
	close(stop)

	select {
	case synced := <-ended:
		if synced {
			t.Error("reported a sync that never happened")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("still waiting after stop")
	}
}
