/**
 * Sign-up form rules, mirrored from backend/app/schemas/auth.py
 * (RegisterRequest) so the form can explain problems before submitting.
 * The server stays the authority and re-validates everything.
 */
export const PASSWORD_MIN_LENGTH = 12;
export const PASSWORD_MAX_LENGTH = 128;
export const FULL_NAME_MAX_LENGTH = 150;

export interface RegistrationInput {
  fullName: string;
  email: string;
  password: string;
  confirm: string;
}

export type RegistrationErrors = Partial<Record<keyof RegistrationInput, string>>;

// Deliberately simple: the server's EmailStr is the real check.
const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

/** The server's password rules (RegisterRequest / PasswordChangeRequest); null when acceptable. */
export function passwordRuleError(pw: string): string | null {
  if (pw.length < PASSWORD_MIN_LENGTH) return `Use at least ${PASSWORD_MIN_LENGTH} characters.`;
  if (pw.length > PASSWORD_MAX_LENGTH) return `Use at most ${PASSWORD_MAX_LENGTH} characters.`;
  if (pw.trim() !== pw) return "The password must not start or end with a space.";
  if (/^[a-z]+$/.test(pw)) return "Add an upper-case letter, a digit or a symbol.";
  return null;
}

export function validateRegistration(input: RegistrationInput): RegistrationErrors {
  const errors: RegistrationErrors = {};
  const name = input.fullName.trim();
  if (!name) errors.fullName = "Enter your full name.";
  else if (name.length > FULL_NAME_MAX_LENGTH) errors.fullName = `Use at most ${FULL_NAME_MAX_LENGTH} characters.`;

  const email = input.email.trim();
  if (!email) errors.email = "Enter your e-mail address.";
  else if (email.length > 255 || !EMAIL.test(email)) errors.email = "Enter a valid e-mail address.";

  const pw = input.password;
  const pwError = passwordRuleError(pw);
  if (pwError) errors.password = pwError;

  if (!input.confirm) errors.confirm = "Repeat the password.";
  else if (input.confirm !== pw) errors.confirm = "The passwords do not match.";
  return errors;
}

/** Rough strength hint for the form; never a substitute for the server rules. */
export function passwordStrength(pw: string): "weak" | "fair" | "strong" {
  const classes = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((r) => r.test(pw)).length;
  if (pw.length >= 16 && classes >= 3) return "strong";
  if (pw.length >= PASSWORD_MIN_LENGTH && classes >= 2) return "fair";
  return "weak";
}

/** Map a server refusal to a message for the form. */
export function registrationErrorMessage(status: number, detail: string | undefined): string {
  if (status === 409) return "An account with this e-mail address already exists. Sign in instead.";
  if (status === 403) return "Accounts are created by invitation. Ask your organisation's administrator to invite you.";
  if (status === 429) return "Too many sign-up attempts from this address. Wait a little and try again.";
  if (status === 422) return detail ? `The server rejected the details: ${detail}` : "The server rejected the details.";
  return detail || "Registration failed. Try again.";
}
