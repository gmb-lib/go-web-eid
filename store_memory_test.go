package webeid

import (
	"context"
	"testing"
	"time"

	"github.com/go-quicktest/qt"

	"github.com/gmb-lib/go-web-eid/exceptions"
)

// The store keeps a nonce for exactly the lifetime it was built with: the sweep
// that runs on Put leaves one that is just that old and drops an older one.
func TestInMemoryStoreLifetimeBoundary(t *testing.T) {
	now := time.Date(2030, time.January, 1, 12, 0, 0, 0, time.UTC)

	for _, ttl := range []time.Duration{90 * time.Second, 20 * time.Minute} {
		var session string
		store := NewInMemoryStore(func(context.Context) (string, error) { return session, nil }, ttl)
		store.now = func() time.Time { return now }
		store.entries["inside"] = &ChallengeNonce{IssuedAt: now.Add(-ttl)}
		store.entries["past"] = &ChallengeNonce{IssuedAt: now.Add(-ttl - time.Nanosecond)}

		session = "other"
		qt.Assert(t, qt.IsNil(store.Put(context.Background(), &ChallengeNonce{IssuedAt: now})))

		session = "inside"
		_, err := store.GetAndRemove(context.Background())
		qt.Check(t, qt.IsNil(err), qt.Commentf("ttl %s, just inside", ttl))

		session = "past"
		_, err = store.GetAndRemove(context.Background())
		qt.Check(t, qt.ErrorIs(err, exceptions.ErrChallengeNonceNotFound), qt.Commentf("ttl %s, just past", ttl))
	}
}

func TestInMemoryStoreSweepsExpired(t *testing.T) {
	key := func(context.Context) (string, error) { return "s", nil }
	store := NewInMemoryStore(key, time.Hour)

	// Inject an already-expired nonce, then store a fresh one which triggers a sweep.
	store.now = func() time.Time { return time.Now() }
	store.entries["other"] = &ChallengeNonce{IssuedAt: time.Now().Add(-2 * time.Hour)}

	err := store.Put(context.Background(), &ChallengeNonce{
		Base64EncodedNonce: "fresh",
		IssuedAt:           time.Now(),
	})
	qt.Assert(t, qt.IsNil(err))

	// The expired "other" entry must have been swept.
	_, ok := store.entries["other"]
	qt.Check(t, qt.IsFalse(ok))

	got, err := store.GetAndRemove(context.Background())
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(got.Base64EncodedNonce, "fresh"))
}

func TestInMemoryStoreDefaultsTTL(t *testing.T) {
	store := NewInMemoryStore(func(context.Context) (string, error) { return "s", nil }, 0)
	qt.Check(t, qt.Equals(store.ttl, DefaultNonceTTL))
}

func TestInMemoryStorePropagatesKeyError(t *testing.T) {
	wantErr := context.Canceled
	store := NewInMemoryStore(func(context.Context) (string, error) { return "", wantErr }, time.Minute)

	err := store.Put(context.Background(), &ChallengeNonce{})
	qt.Check(t, qt.ErrorIs(err, wantErr))

	_, err = store.GetAndRemove(context.Background())
	qt.Check(t, qt.ErrorIs(err, wantErr))
}
