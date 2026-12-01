package equipment

import (
	"encoding/json"
	"errors"
	"time"
)

var (
	ErrNotFound      = errors.New("equipment not found")
	ErrConflict      = errors.New("equipment conflict")
	ErrDMXConflict   = errors.New("DMX address conflict")
	ErrDuplicateName = errors.New("equipment name already exists")
	ErrInvalidStatus = errors.New("invalid equipment status")
	ErrInvalidModule = errors.New("invalid equipment module")
	ErrInvalidKind   = errors.New("invalid equipment kind")
)

var validStatuses = map[string]bool{
	"ok": true, "to-check": true, "hs": true, "repair": true,
}

var validKinds = map[string]map[string]bool{
	"lighting": {"moving-head": true, "fixed": true, "laser": true, "other": true},
	"audio":    {"microphone": true, "wireless": true, "console": true, "speaker": true, "other": true},
	"stage":    {"set": true, "safety": true, "rigging": true, "other": true},
}

type Position struct {
	X float64 `json:"x"`
	Y float64 `json:"y"`
	Z float64 `json:"z"`
}

type doc struct {
	ID                string     `json:"_id"`
	Rev               string     `json:"_rev,omitempty"`
	Type              string     `json:"type"`
	TheatreID         string     `json:"theatre_id"`
	ProjectID         string     `json:"project_id"`
	Module            string     `json:"module"`
	Name              string     `json:"name"`
	Kind              string     `json:"kind"`
	QRCode            string     `json:"qr_code,omitempty"`
	Status            string     `json:"status"`
	Location          string     `json:"location,omitempty"`
	Zone              string     `json:"zone,omitempty"`
	ResponsiblePerson string     `json:"responsible_person,omitempty"`
	LastCheck         *time.Time `json:"last_check,omitempty"`
	Position          *Position  `json:"position,omitempty"`
	AvailableFrom     string     `json:"available_from,omitempty"`
	AvailableTo       string     `json:"available_to,omitempty"`
	DMXUniverse       *int       `json:"dmx_universe,omitempty"`
	DMXAddress        *int       `json:"dmx_address,omitempty"`
	DMXChannels       int        `json:"dmx_channels,omitempty"`
	Notes             string     `json:"notes,omitempty"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
}

type Equipment struct {
	ID                string     `json:"id"`
	TheatreID         string     `json:"theatre_id"`
	ProjectID         string     `json:"project_id"`
	Module            string     `json:"module"`
	Name              string     `json:"name"`
	Kind              string     `json:"kind"`
	QRCode            string     `json:"qr_code,omitempty"`
	Status            string     `json:"status"`
	Location          string     `json:"location,omitempty"`
	Zone              string     `json:"zone,omitempty"`
	ResponsiblePerson string     `json:"responsible_person,omitempty"`
	LastCheck         *time.Time `json:"last_check,omitempty"`
	Position          *Position  `json:"position,omitempty"`
	AvailableFrom     string     `json:"available_from,omitempty"`
	AvailableTo       string     `json:"available_to,omitempty"`
	DMXUniverse       *int       `json:"dmx_universe,omitempty"`
	DMXAddress        *int       `json:"dmx_address,omitempty"`
	DMXChannels       int        `json:"dmx_channels,omitempty"`
	Notes             string     `json:"notes,omitempty"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
}

type Input struct {
	Name              string     `json:"name"`
	Kind              string     `json:"kind"`
	QRCode            string     `json:"qr_code"`
	Status            string     `json:"status"`
	Location          string     `json:"location"`
	Zone              string     `json:"zone"`
	ResponsiblePerson string     `json:"responsible_person"`
	LastCheck         *time.Time `json:"last_check"`
	Position          *Position  `json:"position"`
	AvailableFrom     *string    `json:"available_from"`
	AvailableTo       *string    `json:"available_to"`
	DMXUniverse       *int       `json:"dmx_universe"`
	DMXAddress        *int       `json:"dmx_address"`
	DMXChannels       int        `json:"dmx_channels"`
	Notes             string     `json:"notes"`
}

// UpdateInput distinguishes omitted fields from explicitly supplied empty values.
type UpdateInput struct {
	Name              *string     `json:"name"`
	Kind              *string     `json:"kind"`
	QRCode            *string     `json:"qr_code"`
	Status            *string     `json:"status"`
	Location          *string     `json:"location"`
	Zone              *string     `json:"zone"`
	ResponsiblePerson *string     `json:"responsible_person"`
	LastCheck         *time.Time  `json:"last_check"`
	Position          *Position   `json:"position"`
	AvailableFrom     *string     `json:"available_from"`
	AvailableTo       *string     `json:"available_to"`
	DMXUniverse       optionalInt `json:"dmx_universe"`
	DMXAddress        optionalInt `json:"dmx_address"`
	DMXChannels       *int        `json:"dmx_channels"`
	Notes             *string     `json:"notes"`
}

// optionalInt separates an omitted JSON field (Set is false) from an explicit
// null (Set is true and Value is nil), which a plain *int cannot do.
type optionalInt struct {
	Set   bool
	Value *int
}

// UnmarshalJSON is only called when the field is present, including for null.
func (o *optionalInt) UnmarshalJSON(data []byte) error {
	o.Set = true
	return json.Unmarshal(data, &o.Value)
}

func (o optionalInt) or(fallback *int) *int {
	if o.Set {
		return o.Value
	}
	return fallback
}

func valueOr[T any](value *T, fallback T) T {
	if value != nil {
		return *value
	}
	return fallback
}

type ValidationError struct{ Message string }

func (e *ValidationError) Error() string { return e.Message }

func toPublic(d *doc) *Equipment {
	return &Equipment{
		ID: d.ID, TheatreID: d.TheatreID, ProjectID: d.ProjectID, Module: d.Module, Name: d.Name, Kind: d.Kind,
		QRCode: d.QRCode, Status: d.Status, Location: d.Location, Zone: d.Zone,
		ResponsiblePerson: d.ResponsiblePerson, LastCheck: d.LastCheck, Position: d.Position,
		AvailableFrom: d.AvailableFrom, AvailableTo: d.AvailableTo,
		DMXUniverse: d.DMXUniverse, DMXAddress: d.DMXAddress, DMXChannels: d.DMXChannels,
		Notes: d.Notes, CreatedAt: d.CreatedAt, UpdatedAt: d.UpdatedAt,
	}
}

func toPublicSlice(docs []doc) []Equipment {
	result := make([]Equipment, 0, len(docs))
	for i := range docs {
		result = append(result, *toPublic(&docs[i]))
	}
	return result
}
