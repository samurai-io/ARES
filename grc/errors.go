package grc

import "errors"

// ValidationError marks deterministic input validation failures that HTTP
// handlers map to 422 Unprocessable Entity.
type ValidationError string

func (e ValidationError) Error() string { return string(e) }

func ErrValidation(msg string) error { return ValidationError(msg) }

func IsValidationError(err error) bool {
	var v ValidationError
	return errors.As(err, &v)
}
