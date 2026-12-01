package equipment

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stageops/backend/internal/tenant"
	"github.com/stretchr/testify/assert"
)

// slowStore keeps equipment in memory and leaves time between a listing and
// the write that follows, as a real database does.
type slowStore struct {
	mu   sync.Mutex
	docs []doc
}

func (s *slowStore) List(context.Context) ([]doc, error) {
	s.mu.Lock()
	result := append([]doc(nil), s.docs...)
	s.mu.Unlock()
	time.Sleep(10 * time.Millisecond)
	return result, nil
}

func (s *slowStore) FindByID(_ context.Context, id string) (*doc, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, item := range s.docs {
		if item.ID == id {
			return &item, nil
		}
	}
	return nil, ErrNotFound
}

func (s *slowStore) Create(_ context.Context, item *doc) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.docs = append(s.docs, *item)
	return nil
}

func (s *slowStore) Update(_ context.Context, item *doc) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.docs {
		if s.docs[i].ID == item.ID {
			s.docs[i] = *item
		}
	}
	return nil
}

func (s *slowStore) Delete(context.Context, string, string) error { return nil }

// concurrently runs task n times at once and counts each outcome.
func concurrently(n int, task func(i int) error) (succeeded int, failures []error) {
	var waitGroup sync.WaitGroup
	results := make(chan error, n)
	for i := range n {
		waitGroup.Go(func() { results <- task(i) })
	}
	waitGroup.Wait()
	close(results)
	for err := range results {
		if err == nil {
			succeeded++
			continue
		}
		failures = append(failures, err)
	}
	return succeeded, failures
}

func TestConcurrentCreationsKeepDMXAndNamesUnique(t *testing.T) {
	ctx := tenant.WithTheatreID(context.Background(), "theatre::one")
	cases := map[string]struct {
		input func(i int) Input
		want  error
	}{
		"DMX": {func(i int) Input {
			return Input{Name: fmt.Sprintf("Spot %d", i), Kind: "fixed", DMXUniverse: new(1), DMXAddress: new(100)}
		}, ErrDMXConflict},
		"name": {func(int) Input { return Input{Name: "Spot", Kind: "fixed"} }, ErrDuplicateName},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			service := NewService(&slowStore{}, nil, nil)

			succeeded, failures := concurrently(5, func(i int) error {
				_, err := service.Create(ctx, "project::1", "lighting", tc.input(i), "user::1", "lumiere")
				return err
			})

			assert.Equal(t, 1, succeeded)
			for _, err := range failures {
				assert.True(t, errors.Is(err, tc.want), "unexpected error: %v", err)
			}
		})
	}
}

func TestConcurrentUpdatesKeepDMXUnique(t *testing.T) {
	store := &slowStore{}
	for i := range 3 {
		store.docs = append(store.docs, doc{
			ID: fmt.Sprintf("equipment::%d", i), Type: docType, ProjectID: "project::1", Module: "lighting",
			Name: fmt.Sprintf("Spot %d", i), Kind: "fixed", Status: "ok",
		})
	}
	service := NewService(store, nil, nil)

	succeeded, _ := concurrently(3, func(i int) error {
		_, err := service.Update(context.Background(), "project::1", "lighting", fmt.Sprintf("equipment::%d", i), UpdateInput{
			DMXUniverse: optionalInt{Set: true, Value: new(1)}, DMXAddress: optionalInt{Set: true, Value: new(100)},
		}, "user::1", "lumiere")
		return err
	})

	assert.Equal(t, 1, succeeded)
}

func TestScopesDoNotBlockEachOther(t *testing.T) {
	var locks scopeLocks
	release := locks.acquire("project::1", "lighting")
	defer release()

	done := make(chan struct{})
	go func() {
		locks.acquire("project::1", "audio")()
		locks.acquire("project::2", "lighting")()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("another scope must stay available")
	}
}
