package auth

import "github.com/gofiber/fiber/v2"

// ForgotPassword handles POST /api/auth/forgot-password. The answer is the same
// whether the account exists or not.
func (h *Handler) ForgotPassword(c *fiber.Ctx) error {
	var body struct {
		Email string `json:"email"`
	}
	if err := parseJSONBody(c, &body); err != nil || body.Email == "" {
		return respondError(c, fiber.StatusBadRequest, "VALIDATION_ERROR", "L'adresse email est requise.")
	}
	if err := h.service.RequestPasswordReset(c.UserContext(), body.Email); err != nil {
		return mapServiceError(c, err)
	}
	return c.Status(fiber.StatusAccepted).JSON(fiber.Map{"status": "reset_sent_if_account_exists"})
}

// ResetPassword handles POST /api/auth/reset-password.
func (h *Handler) ResetPassword(c *fiber.Ctx) error {
	var body struct {
		Token    string `json:"token"`
		Password string `json:"password"`
	}
	if err := parseJSONBody(c, &body); err != nil || body.Token == "" {
		return respondError(c, fiber.StatusBadRequest, "VALIDATION_ERROR", "Le token de réinitialisation et le mot de passe sont requis.")
	}
	if err := h.service.ResetPassword(c.UserContext(), body.Token, body.Password); err != nil {
		return mapServiceError(c, err)
	}
	return c.SendStatus(fiber.StatusNoContent)
}
