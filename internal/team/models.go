package team

import (
	"errors"
	"time"
)

var (
	ErrNotFound = errors.New("team member not found")
	ErrConflict = errors.New("team member conflict")
)

type doc struct {
	ID          string    `json:"_id"`
	Rev         string    `json:"_rev,omitempty"`
	Type        string    `json:"type"`
	TheatreID   string    `json:"theatre_id"`
	Name        string    `json:"name"`
	Role        string    `json:"role"`
	Avatar      string    `json:"avatar,omitempty"`
	Email       string    `json:"email"`
	Phone       string    `json:"phone,omitempty"`
	Permissions []string  `json:"permissions"`
	CreatedAt   time.Time `json:"created_at,omitzero"`
	UpdatedAt   time.Time `json:"updated_at,omitzero"`
}

type Member struct {
	ID          string    `json:"id"`
	TheatreID   string    `json:"theatre_id"`
	Name        string    `json:"name"`
	Role        string    `json:"role"`
	Avatar      string    `json:"avatar,omitempty"`
	Email       string    `json:"email"`
	Phone       string    `json:"phone,omitempty"`
	Permissions []string  `json:"permissions"`
	CreatedAt   time.Time `json:"created_at,omitzero"`
	UpdatedAt   time.Time `json:"updated_at,omitzero"`
}

type Input struct {
	Name        string   `json:"name"`
	Role        string   `json:"role"`
	Avatar      string   `json:"avatar"`
	Email       string   `json:"email"`
	Phone       string   `json:"phone"`
	Permissions []string `json:"permissions"`
}

// UpdateInput distinguishes omitted fields from explicitly supplied empty values.
type UpdateInput struct {
	Name        *string   `json:"name"`
	Role        *string   `json:"role"`
	Avatar      *string   `json:"avatar"`
	Email       *string   `json:"email"`
	Phone       *string   `json:"phone"`
	Permissions *[]string `json:"permissions"`
}

func valueOr[T any](value *T, fallback T) T {
	if value != nil {
		return *value
	}
	return fallback
}

// input returns the editable fields of a stored member.
func (d *doc) input() *Input {
	return &Input{Name: d.Name, Role: d.Role, Avatar: d.Avatar, Email: d.Email, Phone: d.Phone, Permissions: d.Permissions}
}

// apply replaces the editable fields of a stored member.
func (d *doc) apply(input *Input) {
	d.Name, d.Role, d.Avatar = input.Name, input.Role, input.Avatar
	d.Email, d.Phone, d.Permissions = input.Email, input.Phone, nilToEmpty(input.Permissions)
}

type ValidationError struct{ Message string }

func (e *ValidationError) Error() string { return e.Message }

func toPublic(d *doc) *Member {
	return &Member{
		ID:          d.ID,
		TheatreID:   d.TheatreID,
		Name:        d.Name,
		Role:        d.Role,
		Avatar:      d.Avatar,
		Email:       d.Email,
		Phone:       d.Phone,
		Permissions: nilToEmpty(d.Permissions),
		CreatedAt:   d.CreatedAt, UpdatedAt: d.UpdatedAt,
	}
}

func toPublicSlice(docs []doc) []Member {
	out := make([]Member, len(docs))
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
