package projects

import "errors"

var (
	ErrNotFound error = notFoundError{}
	ErrConflict       = errors.New("project revision conflict")
	ErrNotEmpty       = errors.New("project still has content")
)

// notFoundError lets other packages recognize a missing project through its
// NotFound method, without importing this package.
type notFoundError struct{}

func (notFoundError) Error() string { return "project not found" }

// NotFound reports that the project does not exist in the caller's theatre.
func (notFoundError) NotFound() bool { return true }

// ValidationError describes a client-provided field that is invalid.
type ValidationError struct {
	Message string
}

func (e *ValidationError) Error() string {
	return e.Message
}
