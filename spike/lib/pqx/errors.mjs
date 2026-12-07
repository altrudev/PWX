// PQX error codes (docs/PQX-MIGRATION.md section 8). Every refusal in lib/pqx carries one of these
// codes. Messages never include key material, signatures or message bytes.
export const PQX_ERR = Object.freeze({
  MALFORMED_PAYLOAD: "PQX_ERR_MALFORMED_PAYLOAD",
  DOMAIN_MISMATCH: "PQX_ERR_DOMAIN_MISMATCH",
  HASH_MISMATCH: "PQX_ERR_HASH_MISMATCH",
  CLASSICAL_SIG_INVALID: "PQX_ERR_CLASSICAL_SIG_INVALID",
  PQC_SIG_INVALID: "PQX_ERR_PQC_SIG_INVALID",
  PQC_UNSUPPORTED: "PQX_ERR_PQC_UNSUPPORTED",
  DOWNGRADE_FORBIDDEN: "PQX_ERR_DOWNGRADE_FORBIDDEN",
  LINEAGE_BROKEN: "PQX_ERR_LINEAGE_BROKEN",
  REVOKED_OR_UNTRUSTED: "PQX_ERR_REVOKED_OR_UNTRUSTED",
  OFFLINE_PROOF_MISSING: "PQX_ERR_OFFLINE_PROOF_MISSING",
});

export class PqxError extends Error {
  constructor(code, detail = "") {
    super(detail ? `${code}: ${detail}` : code);
    this.name = "PqxError";
    this.code = code;
  }
}

export const fail = (code, detail) => { throw new PqxError(code, detail); };
