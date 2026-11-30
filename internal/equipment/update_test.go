package equipment

import (
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// storedSpot is a fully described, out-of-order projector.
func storedSpot() doc {
	lastCheck := time.Date(2027, 6, 1, 9, 0, 0, 0, time.UTC)
	universe, address := 1, 100
	return doc{
		ID: "equipment::1", Rev: "2-rev", Type: docType, TheatreID: "theatre::one",
		ProjectID: "project::1", Module: "lighting", Name: "Spot 1", Kind: "moving-head",
		QRCode: "QR-1", Status: "hs", Location: "Grill", Zone: "Jardin",
		ResponsiblePerson: "Mila", LastCheck: &lastCheck, Position: &Position{X: 2, Y: 4, Z: 1},
		AvailableFrom: "2027-06-11", AvailableTo: "2027-06-12",
		DMXUniverse: &universe, DMXAddress: &address, DMXChannels: 16, Notes: "Lampe à changer",
	}
}

// patchSpot sends a raw JSON body through the real handler and service.
func patchSpot(t *testing.T, repo *repositoryMock, module, body string) (int, map[string]any) {
	t.Helper()
	app := fiber.New()
	app.Patch("/projects/:projectId/equipment/:module/:id", identity(), NewHandler(NewService(repo, nil, festival)).Update)
	req := httptest.NewRequest(fiber.MethodPatch, "/projects/project::1/equipment/"+module+"/equipment::1", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")

	response, err := app.Test(req)
	require.NoError(t, err)
	defer response.Body.Close()
	var payload map[string]any
	require.NoError(t, json.NewDecoder(response.Body).Decode(&payload))
	return response.StatusCode, payload
}

func TestUpdateChangesOnlySuppliedField(t *testing.T) {
	lastCheck := time.Date(2027, 6, 11, 9, 0, 0, 0, time.UTC)
	cases := map[string]struct {
		body  string
		apply func(*doc)
	}{
		"name":               {`{"name":" Spot 2 "}`, func(d *doc) { d.Name = "Spot 2" }},
		"kind":               {`{"kind":"fixed"}`, func(d *doc) { d.Kind = "fixed" }},
		"qr_code":            {`{"qr_code":"QR-2"}`, func(d *doc) { d.QRCode = "QR-2" }},
		"status":             {`{"status":"repair"}`, func(d *doc) { d.Status = "repair" }},
		"location":           {`{"location":"Atelier"}`, func(d *doc) { d.Location = "Atelier" }},
		"zone":               {`{"zone":"Cour"}`, func(d *doc) { d.Zone = "Cour" }},
		"responsible_person": {`{"responsible_person":"Jean"}`, func(d *doc) { d.ResponsiblePerson = "Jean" }},
		"last_check":         {`{"last_check":"2027-06-11T09:00:00Z"}`, func(d *doc) { d.LastCheck = &lastCheck }},
		"position":           {`{"position":{"x":9,"y":8,"z":7}}`, func(d *doc) { d.Position = &Position{X: 9, Y: 8, Z: 7} }},
		"available_from":     {`{"available_from":"2027-06-10"}`, func(d *doc) { d.AvailableFrom = "2027-06-10" }},
		"available_to":       {`{"available_to":"2027-06-13"}`, func(d *doc) { d.AvailableTo = "2027-06-13" }},
		"dmx_universe":       {`{"dmx_universe":2}`, func(d *doc) { d.DMXUniverse = new(2) }},
		"dmx_address":        {`{"dmx_address":200}`, func(d *doc) { d.DMXAddress = new(200) }},
		"dmx_channels":       {`{"dmx_channels":8}`, func(d *doc) { d.DMXChannels = 8 }},
		"notes":              {`{"notes":"RAS"}`, func(d *doc) { d.Notes = "RAS" }},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			repo := &repositoryMock{docs: []doc{storedSpot()}}
			want := storedSpot()
			tc.apply(&want)

			status, _ := patchSpot(t, repo, "lighting", tc.body)

			require.Equal(t, fiber.StatusOK, status)
			require.NotNil(t, repo.updated)
			want.UpdatedAt = repo.updated.UpdatedAt
			assert.Equal(t, want, *repo.updated)
		})
	}
}

func TestUpdateClearsTextWithEmptyString(t *testing.T) {
	repo := &repositoryMock{docs: []doc{storedSpot()}}
	want := storedSpot()
	want.QRCode, want.Location, want.Zone, want.ResponsiblePerson, want.Notes = "", "", "", "", ""

	status, _ := patchSpot(t, repo, "lighting", `{"qr_code":"","location":"","zone":"","responsible_person":"","notes":""}`)

	require.Equal(t, fiber.StatusOK, status)
	want.UpdatedAt = repo.updated.UpdatedAt
	assert.Equal(t, want, *repo.updated)
}

func TestUpdateKeepsStatusWhenEmpty(t *testing.T) {
	repo := &repositoryMock{docs: []doc{storedSpot()}}

	status, _ := patchSpot(t, repo, "lighting", `{"status":"","notes":"RAS"}`)

	require.Equal(t, fiber.StatusOK, status)
	assert.Equal(t, "hs", repo.updated.Status)
}

func TestUpdateRemovesDMXWithNull(t *testing.T) {
	repo := &repositoryMock{docs: []doc{storedSpot()}}

	status, payload := patchSpot(t, repo, "lighting", `{"dmx_universe":null,"dmx_address":null}`)

	require.Equal(t, fiber.StatusOK, status)
	assert.Nil(t, repo.updated.DMXUniverse)
	assert.Nil(t, repo.updated.DMXAddress)
	assert.Zero(t, repo.updated.DMXChannels)
	assert.NotContains(t, payload, "dmx_universe")
	assert.Equal(t, "hs", repo.updated.Status)
}

func TestUpdateWithoutChangeWritesNothing(t *testing.T) {
	for _, body := range []string{`{}`, `{"status":null,"notes":null}`} {
		repo := &repositoryMock{docs: []doc{storedSpot()}}

		status, payload := patchSpot(t, repo, "lighting", body)

		assert.Equal(t, fiber.StatusOK, status)
		assert.Equal(t, "hs", payload["status"])
		assert.Zero(t, repo.updates)
	}
}

func TestUpdateRejectsInvalidMergedEquipment(t *testing.T) {
	cases := map[string]string{
		"empty name":            `{"name":"  "}`,
		"unknown kind":          `{"kind":"microphone"}`,
		"unknown status":        `{"status":"lost"}`,
		"universe removed only": `{"dmx_universe":null}`,
		"address removed only":  `{"dmx_address":null}`,
		"channels without DMX":  `{"dmx_universe":null,"dmx_address":null,"dmx_channels":4}`,
		"stored channels over":  `{"dmx_address":500}`,
		"malformed DMX":         `{"dmx_universe":"one"}`,
		"window inverted":       `{"available_from":"2027-06-13"}`,
	}

	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			repo := &repositoryMock{docs: []doc{storedSpot()}}

			status, _ := patchSpot(t, repo, "lighting", body)

			assert.Equal(t, fiber.StatusBadRequest, status)
			assert.Zero(t, repo.updates)
		})
	}
}

func TestUpdateChecksConflictsAgainstStoredValues(t *testing.T) {
	neighbour := storedSpot()
	neighbour.ID, neighbour.Name = "equipment::2", "Spot 2"
	neighbour.DMXUniverse, neighbour.DMXAddress = new(2), new(110)
	cases := map[string]struct{ body, code string }{
		"universe alone meets stored address": {`{"dmx_universe":2}`, "DMX_CONFLICT"},
		"name already used":                   {`{"name":"SPOT 2"}`, "DUPLICATE_NAME"},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			repo := &repositoryMock{docs: []doc{storedSpot(), neighbour}}

			status, payload := patchSpot(t, repo, "lighting", tc.body)

			require.Equal(t, fiber.StatusConflict, status)
			assert.Equal(t, tc.code, payload["error"].(map[string]any)["code"])
			assert.Zero(t, repo.updates)
		})
	}
}

func TestUpdateReportsScopeAndStorageErrors(t *testing.T) {
	cases := map[string]struct {
		module   string
		storeErr error
		want     int
	}{
		"other module":     {"audio", nil, fiber.StatusNotFound},
		"concurrent write": {"lighting", ErrConflict, fiber.StatusConflict},
		"storage failure":  {"lighting", errors.New("couchdb down"), fiber.StatusInternalServerError},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			repo := &repositoryMock{docs: []doc{storedSpot()}, updateErrs: []error{tc.storeErr}}

			status, _ := patchSpot(t, repo, tc.module, `{"status":"ok"}`)

			assert.Equal(t, tc.want, status)
		})
	}
}
