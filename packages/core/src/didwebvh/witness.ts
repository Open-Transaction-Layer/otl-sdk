/**
 * did:webvh witnesses (did:webvh 1.0 §Witnesses).
 *
 * A witnessed DID lists, in its log parameters, a set of `did:key` witnesses
 * and a threshold. Every entry governed by that list must be approved by at
 * least `threshold` distinct witnesses, whose Data Integrity proofs over
 * `{ "versionId": … }` are published in `did-witness.json` beside the log.
 *
 * ## Which list governs an entry
 *
 *  - If witnessing was active before the entry, the **previous** list governs
 *    it, even when the entry replaces the list or turns witnessing off: changes
 *    "take effect only after the entry in which they are defined has been
 *    published".
 *  - If witnessing was off before the entry (including for the genesis entry)
 *    and the entry turns it on, the new list governs that same entry: "If the
 *    witness property is updated from {}, the change is immediately active".
 *
 * ## Which proofs count
 *
 * A proof from witness W for entry N approves every earlier entry too ("A valid
 * proof from a witness carries the implication that ALL prior DID Log entries
 * are also approved by that witness"). The witness payload carries no DID, so a
 * proof is only ever matched against a `versionId` present in *this* log, at
 * its own position: "Resolvers MUST ignore proofs with versionIds not in the
 * DID Log file". Without that filter a proof copied from another DID's witness
 * file would count here (the `negative-cross-did-witness-replay` vector).
 */

import { fromPublicKeyMultibase } from '@open-transaction-layer/keys';
import { isProofObject, verifyProof, type DataIntegrityProof } from '../proof.ts';
import type { DidLogEntry } from './types.ts';

/** An active witness requirement, after validation. */
export interface WitnessConfig {
  readonly threshold: number;
  /** Witness multikeys (`z6Mk…`), the body of each `did:key` id. Distinct. */
  readonly witnesses: readonly string[];
}

/** What an entry's `witness` parameter does to the witness configuration. */
export type WitnessChange =
  | { readonly kind: 'unchanged' }
  | { readonly kind: 'off' }
  | { readonly kind: 'on'; readonly config: WitnessConfig };

/** One element of `did-witness.json`. */
export interface WitnessProofSet {
  readonly versionId: string;
  readonly proof: readonly DataIntegrityProof[];
}

/** The witness approval status of one log entry. */
export interface WitnessCheck {
  /** 1-based log entry. */
  readonly entry: number;
  readonly versionId: string;
  readonly threshold: number;
  /** Governing witnesses, as `did:key` ids. */
  readonly witnesses: readonly string[];
  /** Governing witnesses with a valid proof for this entry or a later one. */
  readonly approvedBy: readonly string[];
  readonly satisfied: boolean;
}

/**
 * Upper bounds on `did-witness.json`. The file is fetched from the network, so
 * it is hostile input: these keep a forged file from turning verification into
 * unbounded signature checking. Real files are far smaller, since controllers
 * keep only the latest proof per witness.
 */
export const MAX_WITNESS_PROOF_SETS = 10_000;
export const MAX_PROOFS_PER_SET = 100;
export const MAX_WITNESSES = 100;

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

const DID_KEY = /^did:key:(z[1-9A-HJ-NP-Za-km-z]+)$/;
const DID_KEY_URL = /^did:key:(z[1-9A-HJ-NP-Za-km-z]+)#(z[1-9A-HJ-NP-Za-km-z]+)$/;

export const didKeyFor = (multikey: string): string => `did:key:${multikey}`;

/**
 * Parse an entry's `witness` parameter strictly.
 *
 * A malformed value is an error, never "no witnesses": the spec says resolvers
 * "MUST NOT silently coerce a malformed witness to 'no witnesses'", because a
 * DID could then advertise witnesses while having none checked (the
 * `negative-zero-witness-threshold` vector).
 */
export function parseWitnessParameter(
  parameters: Readonly<Record<string, unknown>>,
): { readonly change: WitnessChange } | { readonly error: string } {
  if (!('witness' in parameters)) return { change: { kind: 'unchanged' } };
  const witness = parameters['witness'];

  // `null` is deprecated; like the reference implementation, read it as `{}`.
  if (witness === null) return { change: { kind: 'off' } };
  if (!isRecord(witness)) return { error: 'parameters.witness must be an object' };
  if (Object.keys(witness).length === 0) return { change: { kind: 'off' } };

  const unknownMembers = Object.keys(witness).filter((k) => k !== 'threshold' && k !== 'witnesses');
  if (unknownMembers.length > 0) {
    return { error: `parameters.witness has unknown members: ${unknownMembers.join(', ')}` };
  }

  const { threshold, witnesses } = witness;
  if (!Array.isArray(witnesses) || witnesses.length === 0) {
    return { error: 'parameters.witness.witnesses must be a non-empty array' };
  }
  if (witnesses.length > MAX_WITNESSES) {
    return {
      error: `parameters.witness lists ${witnesses.length} witnesses; at most ${MAX_WITNESSES} are accepted`,
    };
  }

  const multikeys: string[] = [];
  for (const [index, element] of witnesses.entries()) {
    const id: unknown = isRecord(element) ? element['id'] : undefined;
    const match = typeof id === 'string' ? DID_KEY.exec(id) : null;
    if (match?.[1] === undefined) {
      return { error: `parameters.witness.witnesses[${index}].id must be a did:key DID` };
    }
    try {
      if (fromPublicKeyMultibase(match[1]).curve !== 'Ed25519') throw new Error('not Ed25519');
    } catch {
      return {
        error:
          `Witness "${String(id)}" is not an Ed25519 did:key; witness proofs use ` +
          `eddsa-jcs-2022 and need an Ed25519 key`,
      };
    }
    if (multikeys.includes(match[1])) {
      // Each witness must be unique, or one proof would count several times
      // (the `negative-duplicate-witness-ids` vector).
      return { error: `Witness "${String(id)}" is listed more than once` };
    }
    multikeys.push(match[1]);
  }

  if (typeof threshold !== 'number' || !Number.isInteger(threshold) || threshold < 1) {
    return {
      error: `parameters.witness.threshold must be a positive integer, not ${JSON.stringify(threshold)}`,
    };
  }
  if (threshold > multikeys.length) {
    return {
      error: `parameters.witness.threshold is ${threshold} but only ${multikeys.length} witnesses are listed`,
    };
  }

  return { change: { kind: 'on', config: { threshold, witnesses: multikeys } } };
}

/**
 * The configuration governing an entry, given the configuration active before
 * it and the change the entry makes. See the module comment.
 */
export function governingWitness(
  before: WitnessConfig | undefined,
  change: WitnessChange,
): WitnessConfig | undefined {
  if (before !== undefined) return before;
  return change.kind === 'on' ? change.config : undefined;
}

/** The configuration active after an entry. */
export function witnessAfter(
  before: WitnessConfig | undefined,
  change: WitnessChange,
): WitnessConfig | undefined {
  switch (change.kind) {
    case 'unchanged':
      return before;
    case 'off':
      return undefined;
    case 'on':
      return change.config;
  }
}

/**
 * Parse a `did-witness.json` value. Elements that are malformed or name a
 * `versionId` that is not a string are dropped: they cannot count towards any
 * threshold, and the spec lets a resolver ignore proofs it cannot use. A file
 * that is not an array, or exceeds the size limits, is an error.
 */
export function parseWitnessProofs(
  value: unknown,
): { readonly sets: readonly WitnessProofSet[] } | { readonly error: string } {
  if (!Array.isArray(value)) return { error: 'did-witness.json must be a JSON array' };
  if (value.length > MAX_WITNESS_PROOF_SETS) {
    return {
      error: `did-witness.json has ${value.length} entries; at most ${MAX_WITNESS_PROOF_SETS} are accepted`,
    };
  }

  const sets: WitnessProofSet[] = [];
  for (const element of value as unknown[]) {
    if (!isRecord(element) || typeof element['versionId'] !== 'string') continue;
    const proof: unknown = element['proof'];
    const proofs = Array.isArray(proof) ? (proof as unknown[]) : [proof];
    if (proofs.length > MAX_PROOFS_PER_SET) {
      return {
        error:
          `did-witness.json entry for ${element['versionId']} carries ${proofs.length} proofs; ` +
          `at most ${MAX_PROOFS_PER_SET} are accepted`,
      };
    }
    sets.push({ versionId: element['versionId'], proof: proofs.filter(isProofObject) });
  }
  return { sets };
}

/**
 * Check every governed entry against the witness proofs.
 *
 * `governing[i]` is the configuration governing entry i+1, or undefined when
 * the entry needs no witnessing. Each proof is verified at most once per
 * witness and position, and only proofs that are valid, by a witness that some
 * entry lists, for a `versionId` at its own position in this log, count.
 */
export async function checkWitnesses(
  entries: readonly DidLogEntry[],
  governing: readonly (WitnessConfig | undefined)[],
  sets: readonly WitnessProofSet[],
): Promise<{ readonly checks: readonly WitnessCheck[]; readonly rejected: readonly string[] }> {
  const positionOf = new Map<string, number>();
  entries.forEach((entry, index) => positionOf.set(entry.versionId, index + 1));

  // Only witnesses that govern some entry can ever count, so nothing else is
  // verified.
  const relevant = new Set(governing.flatMap((config) => config?.witnesses ?? []));

  // approvedAt[p] = witnesses with a valid proof for the entry at position p.
  const approvedAt = new Map<number, Set<string>>();
  const rejected: string[] = [];

  for (const set of sets) {
    const position = positionOf.get(set.versionId);
    // Not in this log: ignored, and never evidence for any other entry.
    if (position === undefined) continue;
    const approved = approvedAt.get(position) ?? new Set<string>();
    approvedAt.set(position, approved);

    for (const proof of set.proof) {
      const verificationMethod: unknown = proof.verificationMethod;
      const match = typeof verificationMethod === 'string' ? DID_KEY_URL.exec(verificationMethod) : null;
      const multikey = match?.[1];
      if (multikey === undefined || match?.[2] !== multikey) {
        rejected.push(
          `Witness proof for ${set.versionId}: verificationMethod ${JSON.stringify(verificationMethod)} ` +
            `is not a did:key URL whose fragment equals its key`,
        );
        continue;
      }
      if (!relevant.has(multikey) || approved.has(multikey)) continue;

      const cryptosuite: unknown = proof.cryptosuite;
      if (cryptosuite !== 'eddsa-jcs-2022') {
        rejected.push(`Witness proof for ${set.versionId} uses cryptosuite ${JSON.stringify(cryptosuite)}`);
        continue;
      }

      const result = await verifyProof({
        document: { versionId: set.versionId, proof },
        publicKey: fromPublicKeyMultibase(multikey),
        verificationMethod: proof.verificationMethod,
        expectedProofPurpose: 'assertionMethod',
      });
      if (result.verified) approved.add(multikey);
      else rejected.push(`Witness proof for ${set.versionId} by ${didKeyFor(multikey)}: ${result.reason}`);
    }
  }

  const checks: WitnessCheck[] = [];
  governing.forEach((config, index) => {
    if (config === undefined) return;
    const position = index + 1;
    const approvedBy = config.witnesses.filter((witness) => {
      for (const [p, approved] of approvedAt) {
        if (p >= position && approved.has(witness)) return true;
      }
      return false;
    });
    checks.push({
      entry: position,
      versionId: entries[index]?.versionId ?? '',
      threshold: config.threshold,
      witnesses: config.witnesses.map(didKeyFor),
      approvedBy: approvedBy.map(didKeyFor),
      satisfied: approvedBy.length >= config.threshold,
    });
  });

  return { checks, rejected };
}
