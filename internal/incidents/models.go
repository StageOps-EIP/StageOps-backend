package incidents

import (
	"errors"
	"time"
)

var (
	ErrNotFound        = errors.New("incident not found")
	ErrConflict        = errors.New("incident conflict")
	ErrInvalidStatus   = errors.New("invalid incident status")
	ErrInvalidSeverity = errors.New("invalid incident severity")
	ErrInvalidModule   = errors.New("invalid incident module")
)

var validModules = map[string]bool{"lighting": true, "audio": true, "stage": true}

var validStatuses = map[string]bool{
	"open": true, "in-progress": true, "resolved": true, "closed": true,
}

var validSeverities = map[string]bool{
	"low": true, "medium": true, "high": true, "critical": true,
}

type doc struct {
	ID              string     `json:"_id"`
	Rev             string     `json:"_rev,omitempty"`
	Type            string     `json:"type"`
	TheatreID       string     `json:"theatre_id"`
	ProjectID       string     `json:"project_id"`
	Module          string     `json:"module"`
	Title           string     `json:"title"`
	Description     string     `json:"description"`
	Severity        string     `json:"severity"`
	Status          string     `json:"status"`
	EquipmentID     string     `json:"equipment_id,omitempty"`
	Date            string     `json:"date,omitempty"`
	ReportedBy      string     `json:"reported_by"`
	ResolvedAt      *time.Time `json:"resolved_at,omitempty"`
	ResolutionNotes string     `json:"resolution_notes,omitempty"`
	Images          []string   `json:"images"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

type Incident struct {
	ID              string     `json:"id"`
	TheatreID       string     `json:"theatre_id"`
	ProjectID       string     `json:"project_id"`
	Module          string     `json:"module"`
	Title           string     `json:"title"`
	Description     string     `json:"description"`
	Severity        string     `json:"severity"`
	Status          string     `json:"status"`
	EquipmentID     string     `json:"equipment_id,omitempty"`
	Date            string     `json:"date"`
	ReportedBy      string     `json:"reported_by"`
	ResolvedAt      *time.Time `json:"resolved_at,omitempty"`
	ResolutionNotes string     `json:"resolution_notes,omitempty"`
	Images          []string   `json:"images"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

type Input struct {
	Title           string     `json:"title"`
	Description     string     `json:"description"`
	Severity        string     `json:"severity"`
	Status          string     `json:"status"`
	EquipmentID     string     `json:"equipment_id"`
	Date            string     `json:"date"`
	ResolvedAt      *time.Time `json:"resolved_at"`
	ResolutionNotes string     `json:"resolution_notes"`
	Images          []string   `json:"images"`
}

// UpdateInput distinguishes omitted fields from explicitly supplied empty values.
type UpdateInput struct {
	Title           *string    `json:"title"`
	Description     *string    `json:"description"`
	Severity        *string    `json:"severity"`
	Status          *string    `json:"status"`
	EquipmentID     *string    `json:"equipment_id"`
	Date            *string    `json:"date"`
	ResolvedAt      *time.Time `json:"resolved_at"`
	ResolutionNotes *string    `json:"resolution_notes"`
	Images          *[]string  `json:"images"`
}

func valueOr[T any](value *T, fallback T) T {
	if value != nil {
		return *value
	}
	return fallback
}

type ValidationError struct{ Message string }

func (e *ValidationError) Error() string { return e.Message }

func toPublic(d *doc) *Incident {
	return &Incident{
		ID: d.ID, TheatreID: d.TheatreID, ProjectID: d.ProjectID, Module: d.Module, Title: d.Title,
		Description: d.Description, Severity: d.Severity, Status: d.Status,
		EquipmentID: d.EquipmentID, Date: d.day(), ReportedBy: d.ReportedBy, ResolvedAt: d.ResolvedAt,
		ResolutionNotes: d.ResolutionNotes, Images: d.Images, CreatedAt: d.CreatedAt, UpdatedAt: d.UpdatedAt,
	}
}

// day returns the operating date of the incident. Incidents stored before the
// field existed fall back to the UTC day of their creation.
func (d *doc) day() string {
	if d.Date != "" {
		return d.Date
	}
	return d.CreatedAt.UTC().Format(time.DateOnly)
}

func isActive(status string) bool {
	return status == "open" || status == "in-progress"
}

func toPublicSlice(docs []doc) []Incident {
	result := make([]Incident, 0, len(docs))
	for i := range docs {
		result = append(result, *toPublic(&docs[i]))
	}
	return result
}
