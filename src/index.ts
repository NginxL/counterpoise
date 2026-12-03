export {
  compareLex,
  concatBytes,
  constantTimeEqual,
  decodeBase64Url,
  domainPrefix,
  encodeBase64Url,
  lp,
  lpStr,
  toBytes,
  u32be,
} from "./encoding.js";

export { CounterpoiseCryptoError, CounterpoisePolicyError } from "./errors.js";

export {
  ALGORITHM_REGISTRY,
  getAlgorithm,
  getDistinctAssumptionClasses,
  getDistinctFamilies,
  getKemAlgorithm,
  getSigAlgorithm,
  isKemAlgorithm,
  isKnownAlgorithm,
  isSigAlgorithm,
  listAlgorithms,
  type AlgorithmFamily,
  type AlgorithmFilter,
  type AlgorithmId,
  type AlgorithmKind,
  type AlgorithmSpec,
  type AssumptionClass,
  type KemAlgorithmId,
  type MathToMuddleTier,
  type NistSecurityLevel,
  type SigAlgorithmId,
} from "./registry/index.js";

export {
  POLICY_PRESETS,
  createPolicy,
  evaluatePolicy,
  getPolicyPreset,
  type BuiltinPolicyPresetName,
  type CounterpoiseAuditEvent,
  type CreatePolicyOptions,
  type CryptoPolicy,
  type EvaluatePolicyInput,
  type PolicyEvaluationResult,
  type PolicyFinding,
  type PolicyFindingCode,
  type PolicyMode,
  type PolicyObserver,
  type PolicyRuleSet,
  type UpgradeAction,
} from "./policy/index.js";

export { Keyring } from "./provider/keyring.js";
export { NodeCryptoProvider, defaultCryptoProvider } from "./provider/node.js";
export type {
  AeadSealResult,
  CryptoProvider,
  EncapsulateResult,
  KeyPair,
  PrivateKeyRecord,
  PrivateKeyResolver,
  PublicKeyRecord,
  PublicKeyResolver,
  SerializedPrivateKeyRecord,
  SerializedPublicKeyRecord,
} from "./provider/types.js";

export {
  buildSignatureTranscript,
  sign,
  verify,
  type BuildSignatureTranscriptInput,
  type SignOptions,
  type SignatureBundle,
  type SignatureCheckDetail,
  type SignatureEntry,
  type SignerDescriptor,
  type VerifyOptions,
  type VerifyResult,
} from "./signing/index.js";

export {
  buildKemCombinerInfo,
  buildKemCombinerSalt,
  buildPayloadAad,
  open,
  seal,
  validateEnvelopeStructure,
  type EncryptedEnvelope,
  type EnvelopeGrant,
  type GrantSpec,
  type KemCombinerComponentInput,
  type KemComponent,
  type OpenOptions,
  type OpenResult,
  type SealOptions,
} from "./envelope/index.js";

export {
  evaluateArtifact,
  inspect,
  isEncryptedEnvelope,
  isSignatureBundle,
  needsUpgrade,
  reseal,
  resign,
  rewrap,
  type ArtifactInspection,
  type CounterpoiseArtifact,
  type ResealOptions,
  type ResignOptions,
  type RewrapOptions,
  type UpgradeCheckResult,
} from "./lifecycle/index.js";
