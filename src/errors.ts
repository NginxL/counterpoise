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
export class CounterpoiseCryptoError extends Error {
  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = "CounterpoiseCryptoError";
  }
}
