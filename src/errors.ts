export const ExitCode = {
  OK: 0,
  INTERNAL: 1,
  USAGE: 2,
  SCOPE_NOT_FOUND: 10,
  SCOPE_INVALID: 11,
  AUTHORIZATION_MISSING: 12,
  WINDOW_NOT_OPEN: 13,
  WINDOW_EXPIRED: 14,
  OUT_OF_SCOPE: 20,
  PLATFORM_BLOCKED: 21,
  ACTION_NOT_ALLOWED: 22,
  LIMIT_VIOLATION: 23,
  BUDGET_EXCEEDED: 24,
  KILL_SWITCH: 25,
  INVALID_REQUEST: 26,
  TRANSPORT: 30,
  REDACTION_FAILED: 40,
  LEDGER_WRITE: 41,
  LEDGER_CORRUPT: 42,
  PURGE_FAILED: 43,
  REGRESSION: 50,
} as const;

export type ErrorCode = Exclude<keyof typeof ExitCode, "OK" | "INTERNAL">;

export class StrangerTestError extends Error {
  readonly code: ErrorCode;
  readonly details: Record<string, unknown> | undefined;

  constructor(code: ErrorCode, message: string, details?: Record<string, unknown>) {
    super(message);
    this.name = new.target.name;
    this.code = code;
    this.details = details;
  }

  get exitCode(): number {
    return ExitCode[this.code];
  }
}

type Details = Record<string, unknown>;

export class UsageError extends StrangerTestError {
  constructor(message: string) { super("USAGE", message); }
}
export class ScopeNotFoundError extends StrangerTestError {
  constructor(message: string, details?: Details) { super("SCOPE_NOT_FOUND", message, details); }
}
export class ScopeInvalidError extends StrangerTestError {
  constructor(message: string, details?: Details) { super("SCOPE_INVALID", message, details); }
}
export class AuthorizationMissingError extends StrangerTestError {
  constructor(message: string, details?: Details) { super("AUTHORIZATION_MISSING", message, details); }
}
export class WindowNotOpenError extends StrangerTestError {
  constructor(message: string, details?: Details) { super("WINDOW_NOT_OPEN", message, details); }
}
export class WindowExpiredError extends StrangerTestError {
  constructor(message: string, details?: Details) { super("WINDOW_EXPIRED", message, details); }
}
export class OutOfScopeError extends StrangerTestError {
  constructor(message: string, details?: Details) { super("OUT_OF_SCOPE", message, details); }
}
export class PlatformBlockedError extends StrangerTestError {
  constructor(message: string, details?: Details) { super("PLATFORM_BLOCKED", message, details); }
}
export class ActionNotAllowedError extends StrangerTestError {
  constructor(message: string, details?: Details) { super("ACTION_NOT_ALLOWED", message, details); }
}
export class LimitViolationError extends StrangerTestError {
  constructor(message: string, details?: Details) { super("LIMIT_VIOLATION", message, details); }
}
export class BudgetExceededError extends StrangerTestError {
  constructor(message: string, details?: Details) { super("BUDGET_EXCEEDED", message, details); }
}
export class KillSwitchError extends StrangerTestError {
  constructor(message: string, details?: Details) { super("KILL_SWITCH", message, details); }
}
export class InvalidRequestError extends StrangerTestError {
  constructor(message: string, details?: Details) { super("INVALID_REQUEST", message, details); }
}
export class TransportError extends StrangerTestError {
  constructor(message: string, details?: Details) { super("TRANSPORT", message, details); }
}
export class RedactionError extends StrangerTestError {
  constructor(message: string, details?: Details) { super("REDACTION_FAILED", message, details); }
}
export class LedgerWriteError extends StrangerTestError {
  constructor(message: string, details?: Details) { super("LEDGER_WRITE", message, details); }
}
export class LedgerCorruptError extends StrangerTestError {
  constructor(message: string, details?: Details) { super("LEDGER_CORRUPT", message, details); }
}
export class PurgeError extends StrangerTestError {
  constructor(message: string, details?: Details) { super("PURGE_FAILED", message, details); }
}
