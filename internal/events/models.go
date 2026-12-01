package events

import (
	"errors"
	"time"
)

var (
	ErrNotFound      = errors.New("event not found")
	ErrConflict      = errors.New("event conflict")
	ErrInvalidStatus = errors.New("invalid event status")
)

var validStatuses = map[string]bool{
	"planning": true, "setup": true, "running": true,
	"strike": true, "completed": true,
}

type doc struct {
	ID                string    `json:"_id"`
	Rev               string    `json:"_rev,omitempty"`
	Type              string    `json:"type"`
	TheatreID         string    `json:"theatre_id"`
	Title             string    `json:"title"`
	StartDate         time.Time `json:"startDate"`
	EndDate           time.Time `json:"endDate"`
	Venue             string    `json:"venue"`
	Stage             string    `json:"stage"`
	ChecklistProgress int       `json:"checklistProgress"`
	EquipmentIDs      []string  `json:"equipmentIds"`
	TeamMembers       []string  `json:"teamMembers"`
	Status            string    `json:"status"`
	CreatedAt         time.Time `json:"created_at,omitzero"`
	UpdatedAt         time.Time `json:"updated_at,omitzero"`
}

type Event struct {
	ID                string    `json:"id"`
	TheatreID         string    `json:"theatre_id"`
	Title             string    `json:"title"`
	StartDate         time.Time `json:"startDate"`
	EndDate           time.Time `json:"endDate"`
	Venue             string    `json:"venue"`
	Stage             string    `json:"stage"`
	ChecklistProgress int       `json:"checklistProgress"`
	EquipmentIDs      []string  `json:"equipmentIds"`
	TeamMembers       []string  `json:"teamMembers"`
	Status            string    `json:"status"`
	CreatedAt         time.Time `json:"created_at,omitzero"`
	UpdatedAt         time.Time `json:"updated_at,omitzero"`
}

type Input struct {
	Title             string    `json:"title"`
	StartDate         time.Time `json:"startDate"`
	EndDate           time.Time `json:"endDate"`
	Venue             string    `json:"venue"`
	Stage             string    `json:"stage"`
	ChecklistProgress int       `json:"checklistProgress"`
	EquipmentIDs      []string  `json:"equipmentIds"`
	TeamMembers       []string  `json:"teamMembers"`
	Status            string    `json:"status"`
}

// UpdateInput distinguishes omitted fields from explicitly supplied empty values.
type UpdateInput struct {
	Title             *string    `json:"title"`
	StartDate         *time.Time `json:"startDate"`
	EndDate           *time.Time `json:"endDate"`
	Venue             *string    `json:"venue"`
	Stage             *string    `json:"stage"`
	ChecklistProgress *int       `json:"checklistProgress"`
	EquipmentIDs      *[]string  `json:"equipmentIds"`
	TeamMembers       *[]string  `json:"teamMembers"`
	Status            *string    `json:"status"`
}

func valueOr[T any](value *T, fallback T) T {
	if value != nil {
		return *value
	}
	return fallback
}

// input returns the editable fields of a stored event.
func (d *doc) input() *Input {
	return &Input{
		Title: d.Title, StartDate: d.StartDate, EndDate: d.EndDate, Venue: d.Venue, Stage: d.Stage,
		ChecklistProgress: d.ChecklistProgress, EquipmentIDs: d.EquipmentIDs, TeamMembers: d.TeamMembers, Status: d.Status,
	}
}

// apply replaces the editable fields of a stored event.
func (d *doc) apply(input *Input) {
	d.Title, d.StartDate, d.EndDate = input.Title, input.StartDate, input.EndDate
	d.Venue, d.Stage, d.ChecklistProgress = input.Venue, input.Stage, input.ChecklistProgress
	d.EquipmentIDs, d.TeamMembers = nilToEmpty(input.EquipmentIDs), nilToEmpty(input.TeamMembers)
	d.Status = input.Status
}

type ValidationError struct{ Message string }

func (e *ValidationError) Error() string { return e.Message }

func toPublic(d *doc) *Event {
	return &Event{
		ID:                d.ID,
		TheatreID:         d.TheatreID,
		Title:             d.Title,
		StartDate:         d.StartDate,
		EndDate:           d.EndDate,
		Venue:             d.Venue,
		Stage:             d.Stage,
		ChecklistProgress: d.ChecklistProgress,
		EquipmentIDs:      nilToEmpty(d.EquipmentIDs),
		TeamMembers:       nilToEmpty(d.TeamMembers),
		Status:            d.Status,
		CreatedAt:         d.CreatedAt,
		UpdatedAt:         d.UpdatedAt,
	}
}

func toPublicSlice(docs []doc) []Event {
	out := make([]Event, len(docs))
	for i := range docs {
		out[i] = *toPublic(&docs[i])
	}
	return out
}

func nilToEmpty(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
