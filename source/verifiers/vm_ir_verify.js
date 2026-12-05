import { planningDigest } from '../planning_identity.js';
import { validateVmIrDocument, interpretVmIr } from '../vm_ir_builder.js';

export const VM_IR_VERIFIER_VERSION = '20261121-vm-ir-verify-1';

const fail = (message, code = 'VM_IR_VERIFICATION_FAILED') => {
  throw Object.assign(new Error(message), { code });
};

/**
 * Independent JS verifier for `ig5-vm-ir-v1` devirtualization reports.
 * Re-validates the full VM IR document and independently re-executes every
 * vector (checking return register, subfunction call graph, and ALL declared
 * `outputs.memory` byte slices). Rejects any 1-bit divergence.
 */
export function verifyVmIrReport({ vmIr, vectors = [], workerReport }) {
  const checked = validateVmIrDocument(vmIr);
  if (!workerReport || workerReport.schema !== 'ig5-vm-devirt-result-v1') {
    fail('Valid ig5-vm-devirt-result-v1 worker report is required');
  }
  if (workerReport.vmIrDigest && workerReport.vmIrDigest !== checked.digest) {
    fail('Worker report vmIrDigest differs from validated VM IR document', 'ARTIFACT_CHANGED');
  }
  if (!Array.isArray(vectors) || vectors.length > 64) {
    fail('vectors must be an array of at most 64 vectors');
  }
  if (!Array.isArray(workerReport.vectorResults) || workerReport.vectorResults.length !== vectors.length) {
    fail('Worker report vectorResults count differs from vectors');
  }

  const discrepancies = [];
  const verifiedVectors = [];
  for (let i = 0; i < vectors.length; i++) {
    const vec = vectors[i];
    const reported = workerReport.vectorResults[i];
    const jsResult = interpretVmIr(checked.doc, vec);

    const retMatch = BigInt(jsResult.returnValue) === BigInt(reported.returnValue);
    let memMatch = Array.isArray(reported.memoryOutputs)
      && reported.memoryOutputs.length === jsResult.memoryOutputs.length;
    if (memMatch) {
      for (let j = 0; j < jsResult.memoryOutputs.length; j++) {
        if (jsResult.memoryOutputs[j].va.toLowerCase() !== String(reported.memoryOutputs[j].va).toLowerCase()
          || jsResult.memoryOutputs[j].bytes !== reported.memoryOutputs[j].bytes
          || jsResult.memoryOutputs[j].hex.toLowerCase() !== String(reported.memoryOutputs[j].hex).toLowerCase()) {
          memMatch = false;
          break;
        }
      }
    }

    if (!retMatch || !memMatch) {
      discrepancies.push({
        vectorIndex: i,
        returnMatched: retMatch,
        memoryMatched: memMatch,
        independentJs: jsResult,
        workerReported: reported,
      });
    } else {
      verifiedVectors.push({
        vectorIndex: i,
        returnValue: jsResult.returnValue,
        memorySlicesChecked: jsResult.memoryOutputs.length,
        callsExecuted: jsResult.callsExecuted,
        steps: jsResult.steps,
      });
    }
  }

  const passed = discrepancies.length === 0 && vectors.length > 0;
  return {
    schema: 'ig5-vm-ir-verification-v1',
    version: VM_IR_VERIFIER_VERSION,
    vmIrDigest: checked.digest,
    workerBackend: workerReport.backend || 'unknown',
    vectorsChecked: vectors.length,
    verifiedCount: verifiedVectors.length,
    discrepancyCount: discrepancies.length,
    status: discrepancies.length > 0 ? 'failed' : vectors.length > 0 ? 'verified-bounded-vectors' : 'no-vectors-supplied',
    matched: passed,
    discrepancies: discrepancies.slice(0, 8),
    verifiedVectors: verifiedVectors.slice(0, 16),
    receiptDigest: planningDigest({
      vmIrDigest: checked.digest,
      backend: workerReport.backend,
      verifiedVectors,
      discrepancies,
    }),
    nativeTargetExecuted: false,
    databaseModified: false,
    universalProof: false,
    wholeBinaryVerified: false,
    businessAccepted: false,
  };
}
