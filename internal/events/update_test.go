package events

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v2"
	"github.com/stageops/backend/internal/audit"
	"github.com/stageops/backend/internal/couch"
	"github.com/stageops/backend/internal/tenant"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeCouch serves one document and records what is written to it.
type fakeCouch struct {
	stored      string
	writeStatus int
	written     map[string]any
	writes      int
}

func (f *fakeCouch) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodGet && f.stored == "":
		w.WriteHeader(http.StatusNotFound)
	case r.Method == http.MethodGet:
		_, _ = w.Write([]byte(f.stored))
	case f.writeStatus != 0:
		w.WriteHeader(f.writeStatus)
	default:
		f.writes++
		f.written = map[string]any{}
		_ = json.NewDecoder(r.Body).Decode(&f.written)
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusCreated)
	}
}

type auditLog struct{ entries []audit.AuditEntry }

func (l *auditLog) Log(_ context.Context, entry audit.AuditEntry) error {
	l.entries = append(l.entries, entry)
	return nil
}

func send(t *testing.T, database *fakeCouch, log *auditLog, method, body string) (int, map[string]any) {
	t.Helper()
	server := httptest.NewServer(database)
	defer server.Close()
	handler := NewHandler(NewService(NewRepository(couch.Config{BaseURL: server.URL, DB: "stageops"}), log))
	app := fiber.New()
	app.Use(func(c *fiber.Ctx) error {
		c.Locals("user_id", "user::1")
		c.Locals("role", "rg")
		c.SetUserContext(tenant.WithTheatreID(c.UserContext(), "theatre::one"))
		return c.Next()
	})
	app.Post("/", handler.Create)
	app.Patch("/:id", handler.Update)
	app.Delete("/:id", handler.Delete)
	path := "/event::1"
	if method == http.MethodPost {
		path = "/"
	}
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	response, err := app.Test(req, -1)
	require.NoError(t, err)
	defer response.Body.Close()
	payload := map[string]any{}
	_ = json.NewDecoder(response.Body).Decode(&payload)
	return response.StatusCode, payload
}

const stored = `{"_id":"event::1","_rev":"2-a","type":"event","theatre_id":"theatre::one","title":"Balance","startDate":"2026-06-10T08:00:00Z","endDate":"2026-06-10T12:00:00Z","venue":"Grande salle","stage":"A","checklistProgress":40,"equipmentIds":["equipment::1"],"teamMembers":["member::1"],"status":"running","created_at":"2026-01-01T00:00:00Z","updated_at":"2026-01-02T00:00:00Z"}`

func TestPatchKeepsOmittedFields(t *testing.T) {
	database, log := &fakeCouch{stored: stored}, &auditLog{}

	status, payload := send(t, database, log, http.MethodPatch, `{"title":"Filage"}`)

	require.Equal(t, http.StatusOK, status)
	want := map[string]any{}
	require.NoError(t, json.Unmarshal([]byte(stored), &want))
	want["title"] = "Filage"
	want["updated_at"] = database.written["updated_at"]
	assert.Equal(t, want, database.written)
	assert.NotEqual(t, "2026-01-02T00:00:00Z", database.written["updated_at"])
	assert.Equal(t, "2026-01-01T00:00:00Z", payload["created_at"])
	require.Len(t, log.entries, 1)
	assert.Equal(t, ActionUpdated, log.entries[0].Action)
	assert.Equal(t, "user::1", log.entries[0].AuthorID)
	assert.Equal(t, "event::1", log.entries[0].TargetID)
	assert.Empty(t, log.entries[0].Payload)
}

func TestPatchClearsListsAndOptionalText(t *testing.T) {
	database := &fakeCouch{stored: stored}

	status, _ := send(t, database, &auditLog{}, http.MethodPatch, `{"equipmentIds":[],"venue":"","status":""}`)

	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, []any{}, database.written["equipmentIds"])
	assert.Empty(t, database.written["venue"])
}

func TestPatchWithoutChangeWritesNothing(t *testing.T) {
	for _, body := range []string{`{}`, `{"title":null}`} {
		database, log := &fakeCouch{stored: stored}, &auditLog{}

		status, payload := send(t, database, log, http.MethodPatch, body)

		assert.Equal(t, http.StatusOK, status)
		assert.Equal(t, "event::1", payload["id"])
		assert.Zero(t, database.writes)
		assert.Empty(t, log.entries)
	}
}

func TestPatchRejectsInvalidMergedValue(t *testing.T) {
	for _, body := range []string{`{"title":""}`, `{"status":"unknown"}`, `{"startDate":"demain"}`} {
		database, log := &fakeCouch{stored: stored}, &auditLog{}

		status, _ := send(t, database, log, http.MethodPatch, body)

		assert.Equal(t, http.StatusBadRequest, status, body)
		assert.Zero(t, database.writes)
		assert.Empty(t, log.entries)
	}
}

func TestWritesReportConflictsAndMissingDocuments(t *testing.T) {
	for _, method := range []string{http.MethodPatch, http.MethodDelete} {
		for wantStatus, database := range map[int]*fakeCouch{
			http.StatusConflict:            {stored: stored, writeStatus: http.StatusConflict},
			http.StatusNotFound:            {},
			http.StatusInternalServerError: {stored: stored, writeStatus: http.StatusBadGateway},
		} {
			log := &auditLog{}

			status, _ := send(t, database, log, method, `{"title":"Filage"}`)

			assert.Equal(t, wantStatus, status, method)
			assert.Empty(t, log.entries)
		}
	}
}

func TestCreateAndDeleteAreDatedAndAudited(t *testing.T) {
	database, log := &fakeCouch{stored: stored}, &auditLog{}

	status, payload := send(t, database, log, http.MethodPost, `{"title":"Balance"}`)
	require.Equal(t, http.StatusCreated, status)
	assert.NotEmpty(t, payload["created_at"])
	assert.Equal(t, payload["created_at"], payload["updated_at"])
	assert.Equal(t, "theatre::one", database.written["theatre_id"])

	status, _ = send(t, database, log, http.MethodDelete, "")
	require.Equal(t, http.StatusNoContent, status)
	require.Len(t, log.entries, 2)
	assert.Equal(t, ActionCreated, log.entries[0].Action)
	assert.Equal(t, payload["id"], log.entries[0].TargetID)
	assert.Equal(t, ActionDeleted, log.entries[1].Action)
}

func TestDocumentsWithoutDatesOmitThem(t *testing.T) {
	legacy := strings.NewReplacer(`,"created_at":"2026-01-01T00:00:00Z","updated_at":"2026-01-02T00:00:00Z"`, "").Replace(stored)
	database := &fakeCouch{stored: legacy}

	_, payload := send(t, database, &auditLog{}, http.MethodPatch, `{}`)

	assert.NotContains(t, payload, "created_at")
	assert.NotContains(t, payload, "updated_at")
}
