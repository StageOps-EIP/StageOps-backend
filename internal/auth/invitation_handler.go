package auth

import "github.com/gofiber/fiber/v2"

// InviteUser handles POST /api/users.
// Protected by JWTMiddleware + RequireRole(RoleRG).
func (h *Handler) InviteUser(c *fiber.Ctx) error {
	var input InviteInput
	if err := parseJSONBody(c, &input); err != nil {
		return respondError(c, fiber.StatusBadRequest, "VALIDATION_ERROR", "Corps de requête invalide.")
	}
	user, err := h.service.InviteUser(c.UserContext(), input, localValue(c, "user_id"), localValue(c, "role"))
	if err != nil {
		return mapServiceError(c, err)
	}
	return c.Status(fiber.StatusCreated).JSON(user)
}

// ResendInvitation handles POST /api/users/:id/invitation.
// Protected by JWTMiddleware + RequireRole(RoleRG).
func (h *Handler) ResendInvitation(c *fiber.Ctx) error {
	user, err := h.service.ResendInvitation(c.UserContext(), c.Params("id"), localValue(c, "user_id"), localValue(c, "role"))
	if err != nil {
		return mapServiceError(c, err)
	}
	return c.Status(fiber.StatusOK).JSON(user)
}

// AcceptInvitation handles POST /api/auth/accept-invitation.
func (h *Handler) AcceptInvitation(c *fiber.Ctx) error {
	var body struct {
		Token    string `json:"token"`
		Password string `json:"password"`
	}
	if err := parseJSONBody(c, &body); err != nil || body.Token == "" {
		return respondError(c, fiber.StatusBadRequest, "VALIDATION_ERROR", "Le token d'invitation et le mot de passe sont requis.")
	}
	tokens, err := h.service.AcceptInvitation(c.UserContext(), body.Token, body.Password)
	if err != nil {
		return mapServiceError(c, err)
	}
	return c.Status(fiber.StatusOK).JSON(tokens)
}
