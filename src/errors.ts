import type { PolicyEvaluationResult } from "./policy/types.js";

/**
 * Error thrown when an operation is blocked by an enforced CryptoPolicy.
 */
export class CounterpoisePolicyError extends Error {
  readonly evaluation: PolicyEvaluationResult;

  constructor(message: string, evaluation: PolicyEvaluationResult) {
    super(message);
    this.name = "CounterpoisePolicyError";
    this.evaluation = evaluation;
  }
}

/**
 * Error thrown when an envelope or signature bundle fails structural validation
 * or cryptographic authentication.
 */
/**
 * Throws a TypeError unless `value` is a string. Used for the binding checks
 * (expectedContext, expectedItemId) that callers must state explicitly: leaving
 * them out would let an artifact signed for one purpose verify for another.
 */
export function assertExpectedString(
  value: unknown,
  name: string,
  operation: string,
): asserts value is string {
  if (typeof value !== "string") {
    throw new TypeError(
      `${operation}() requires options.${name} (a string; pass "" only if the artifact was created with an empty ${name === "expectedItemId" ? "item ID" : "context"})`,
    );
  }
}

export class CounterpoiseCryptoError extends Error {
  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = "CounterpoiseCryptoError";
  }
}
