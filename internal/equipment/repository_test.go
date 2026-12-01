package equipment

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stageops/backend/internal/couch"
	"github.com/stageops/backend/internal/tenant"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRepositoryHasProjectContent(t *testing.T) {
	status := http.StatusOK
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, `"theatre::one"`, r.URL.Query().Get("key"))
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"rows":[{"doc":{"_id":"item::1","type":"equipment","theatre_id":"theatre::one","project_id":"project::1"}}]}`))
	}))
	defer server.Close()
	repository := NewRepository(couch.Config{BaseURL: server.URL, DB: "stageops"})
	ctx := tenant.WithTheatreID(context.Background(), "theatre::one")

	found, err := repository.HasProjectContent(ctx, "project::1")
	require.NoError(t, err)
	assert.True(t, found)

	found, err = repository.HasProjectContent(ctx, "project::2")
	require.NoError(t, err)
	assert.False(t, found)

	status = http.StatusBadGateway
	_, err = repository.HasProjectContent(ctx, "project::1")
	assert.Error(t, err)
	_, err = repository.HasProjectContent(context.Background(), "project::1")
	assert.Error(t, err, "a theatre is required")
}
