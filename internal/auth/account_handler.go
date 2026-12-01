package auth

import "github.com/gofiber/fiber/v2"

// SetUserActive handles PATCH /api/users/:id/status.
// Protected by JWTMiddleware + RequireRole(RoleRG).
func (h *Handler) SetUserActive(c *fiber.Ctx) error {
	var body struct {
		Active *bool `json:"active"`
	}
	if err := parseJSONBody(c, &body); err != nil || body.Active == nil {
		return respondError(c, fiber.StatusBadRequest, "VALIDATION_ERROR", "Le champ 'active' est requis.")
	}
	user, err := h.service.SetUserActive(c.UserContext(), c.Params("id"), *body.Active, localValue(c, "user_id"), localValue(c, "role"))
	if err != nil {
		return mapServiceError(c, err)
	}
	return c.Status(fiber.StatusOK).JSON(user)
}

// ChangePassword handles POST /api/auth/change-password for the authenticated user.
func (h *Handler) ChangePassword(c *fiber.Ctx) error {
	var body struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := parseJSONBody(c, &body); err != nil || body.CurrentPassword == "" {
		return respondError(c, fiber.StatusBadRequest, "VALIDATION_ERROR", "Les mots de passe actuel et nouveau sont requis.")
	}
	tokens, err := h.service.ChangePassword(c.UserContext(), localValue(c, "user_id"), body.CurrentPassword, body.NewPassword)
	if err != nil {
		return mapServiceError(c, err)
	}
	return c.Status(fiber.StatusOK).JSON(tokens)
}
