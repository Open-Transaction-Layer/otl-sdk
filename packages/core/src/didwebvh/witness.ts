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

/**
 * The most signature verifications spent on one witness file. The size limits
 * above only bound how much the file can contain, and a file may repeat the
 * same `versionId` in every element, so on their own they still allow a million
 * failing verifications (about a minute of blocked event loop). A witness whose
 * newest proof verifies needs no further checks, so an honest file costs about
 * one verification per witness and this leaves a large margin.
 */
export const MAX_PROOF_VERIFICATIONS = 1_000;

/** How many ignored proofs are described individually; the rest are counted. */
export const MAX_REPORTED_REJECTIONS = 20;

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/**
 * An Ed25519 multikey is the two-byte multicodec prefix 0xed01 and 32 key bytes,
 * which base58btc encodes as `z6Mk` followed by exactly 44 characters. Matching
 * that shape before decoding keeps an attacker's long string away from the
 * base58 decoder, whose cost grows with the square of the input length.
 */
const ED25519_MULTIKEY = 'z6Mk[1-9A-HJ-NP-Za-km-z]{44}';
const DID_KEY = new RegExp(`^did:key:(${ED25519_MULTIKEY})$`);
const DID_KEY_URL = new RegExp(`^did:key:(${ED25519_MULTIKEY})#(${ED25519_MULTIKEY})$`);

export const didKeyFor = (multikey: string): string => `did:key:${multikey}`;

/** C0 and C1 controls, and the Unicode directional marks and overrides. */
const UNSAFE_CHARACTERS = /[\p{Cc}‎‏‪-‮⁦-⁩]/gu;
const MAX_QUOTED_LENGTH = 64;

/**
 * Render untrusted text for an error message: quoted, cut to a short length,
 * with control characters and bidirectional overrides shown as escapes. The
 * strings in did-witness.json and in the log are chosen by the DID's
 * controller, and these messages reach terminals and logs, where a raw escape
 * sequence or newline could rewrite or forge output.
 */
export function quoteUntrusted(value: unknown): string {
  // Values here come from JSON.parse, so only a missing member is not serializable.
  const text = typeof value === 'string' ? value : value === undefined ? 'undefined' : JSON.stringify(value);
  const shown = text.length > MAX_QUOTED_LENGTH ? `${text.slice(0, MAX_QUOTED_LENGTH)}…` : text;
  const escaped = shown.replace(
    UNSAFE_CHARACTERS,
    (character) => `\\u${character.charCodeAt(0).toString(16).padStart(4, '0')}`,
  );
  return `"${escaped.replaceAll('"', '\\"')}"`;
}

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
    const shown = unknownMembers.slice(0, 3).map(quoteUntrusted).join(', ');
    return {
      error: `parameters.witness has unknown members: ${shown}${unknownMembers.length > 3 ? ', …' : ''}`,
    };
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
  const seen = new Set<string>();
  for (const [index, element] of witnesses.entries()) {
    const id: unknown = isRecord(element) ? element['id'] : undefined;
    if (typeof id !== 'string') {
      return { error: `parameters.witness.witnesses[${index}].id must be a did:key DID` };
    }
    // The shape is checked before anything is decoded, so a long or malformed
    // id costs one bounded regular expression and no base58 work.
    const match = DID_KEY.exec(id);
    if (match?.[1] === undefined) {
      return {
        error:
          `Witness ${quoteUntrusted(id)} is not an Ed25519 did:key; witness proofs use ` +
          `eddsa-jcs-2022 and need an Ed25519 key`,
      };
    }
    try {
      if (fromPublicKeyMultibase(match[1]).curve !== 'Ed25519') throw new Error('not Ed25519');
    } catch {
      return {
        error:
          `Witness ${quoteUntrusted(id)} is not an Ed25519 did:key; witness proofs use ` +
          `eddsa-jcs-2022 and need an Ed25519 key`,
      };
    }
    if (seen.has(match[1])) {
      // Each witness must be unique, or one proof would count several times
      // (the `negative-duplicate-witness-ids` vector).
      return { error: `Witness ${quoteUntrusted(id)} is listed more than once` };
    }
    seen.add(match[1]);
    multikeys.push(match[1]);
  }

  if (typeof threshold !== 'number' || !Number.isInteger(threshold) || threshold < 1) {
    return {
      error: `parameters.witness.threshold must be a positive integer, not ${quoteUntrusted(threshold)}`,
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
 * True when some entry switches witnessing on, which is exactly when
 * {@link checkWitnesses} needs `did-witness.json`. A malformed `witness`
 * parameter makes its entry invalid on its own, so it does not count here, and
 * a resolver that asks this question before fetching makes no request for an
 * ordinary DID or for a log that is already refused. The validator decides
 * from the same parser, so the two cannot disagree about when proofs are due.
 */
export function declaresWitnesses(entries: readonly unknown[]): boolean {
  return entries.some((entry) => {
    const parameters = isRecord(entry) ? entry['parameters'] : undefined;
    if (!isRecord(parameters)) return false;
    const parsed = parseWitnessParameter(parameters);
    return 'change' in parsed && parsed.change.kind === 'on';
  });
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
          `did-witness.json entry for ${quoteUntrusted(element['versionId'])} carries ${proofs.length} ` +
          `proofs; at most ${MAX_PROOFS_PER_SET} are accepted`,
      };
    }
    sets.push({ versionId: element['versionId'], proof: proofs.filter(isProofObject) });
  }
  return { sets };
}

/** What {@link checkWitnesses} found. */
export interface WitnessOutcome {
  readonly checks: readonly WitnessCheck[];
  /**
   * Proofs that were looked at and did not count, described for an operator.
   * Bounded: at most {@link MAX_REPORTED_REJECTIONS} are listed, followed by a
   * count of the rest. Proofs that were never looked at, because the same
   * witness had already approved a later entry, are not listed.
   */
  readonly rejected: readonly string[];
  /**
   * True when verification stopped at {@link MAX_PROOF_VERIFICATIONS}. The
   * caller must treat the file as unusable: the checks only reflect the
   * proofs verified before it stopped.
   */
  readonly budgetExceeded: boolean;
}

export interface CheckWitnessOptions {
  /** The time a proof's `expires` is checked against. Defaults to now. */
  readonly now?: Date;
}

/**
 * Check every governed entry against the witness proofs.
 *
 * `governing[i]` is the configuration governing entry i+1, or undefined when
 * the entry needs no witnessing. Only proofs that are valid, by a witness that
 * some entry lists, for a `versionId` at its own position in this log, count.
 *
 * A valid proof for entry N approves every earlier entry too, so a witness is
 * only ever worth its newest valid proof. Positions are therefore tried from
 * the newest down, and once a witness has a verified proof every older proof
 * by it is skipped unverified. That makes an honest file cost about one
 * verification per witness, and the work for a hostile one is capped by
 * {@link MAX_PROOF_VERIFICATIONS}. Working out who approved each entry from
 * that result takes one lookup per governing witness.
 */
export async function checkWitnesses(
  entries: readonly DidLogEntry[],
  governing: readonly (WitnessConfig | undefined)[],
  sets: readonly WitnessProofSet[],
  options: CheckWitnessOptions = {},
): Promise<WitnessOutcome> {
  // Log lines are parsed JSON, so an entry may be `null` or not an object at
  // all. The validator reports that, and it must not stop this check from
  // running, so such an entry simply has no versionId to match.
  const positionOf = new Map<string, number>();
  (entries as readonly unknown[]).forEach((entry, index) => {
    const versionId = isRecord(entry) ? entry['versionId'] : undefined;
    if (typeof versionId === 'string') positionOf.set(versionId, index + 1);
  });

  // Only witnesses that govern some entry can ever count, so nothing else is
  // verified.
  const relevant = new Set(governing.flatMap((config) => config?.witnesses ?? []));

  const rejected: string[] = [];
  let suppressed = 0;
  const reject = (message: string): void => {
    if (rejected.length < MAX_REPORTED_REJECTIONS) rejected.push(message);
    else suppressed += 1;
  };

  // Candidate proofs by log position, after the checks that cost no signature
  // verification.
  const candidates = new Map<number, { multikey: string; proof: DataIntegrityProof }[]>();
  for (const set of sets) {
    const position = positionOf.get(set.versionId);
    // Not in this log: ignored, and never evidence for any other entry.
    if (position === undefined) continue;

    for (const proof of set.proof) {
      const verificationMethod: unknown = proof.verificationMethod;
      const match = typeof verificationMethod === 'string' ? DID_KEY_URL.exec(verificationMethod) : null;
      const multikey = match?.[1];
      if (multikey === undefined || match?.[2] !== multikey) {
        reject(
          `Witness proof for ${quoteUntrusted(set.versionId)}: verificationMethod ` +
            `${quoteUntrusted(verificationMethod)} is not an Ed25519 did:key URL whose fragment equals its key`,
        );
        continue;
      }
      if (!relevant.has(multikey)) continue;

      const cryptosuite: unknown = proof.cryptosuite;
      if (cryptosuite !== 'eddsa-jcs-2022') {
        reject(
          `Witness proof for ${quoteUntrusted(set.versionId)} uses cryptosuite ${quoteUntrusted(cryptosuite)}`,
        );
        continue;
      }

      const atPosition = candidates.get(position) ?? [];
      atPosition.push({ multikey, proof });
      candidates.set(position, atPosition);
    }
  }

  // The newest position at which each witness has a verified proof.
  const newestApproved = new Map<string, number>();
  let verifications = 0;
  let budgetExceeded = false;

  const newestFirst = [...candidates.keys()].sort((a, b) => b - a);
  scan: for (const position of newestFirst) {
    for (const { multikey, proof } of candidates.get(position) ?? []) {
      // Already approved at this position or a later one: this proof cannot
      // add an entry the witness has not approved.
      if (newestApproved.has(multikey)) continue;

      if (verifications >= MAX_PROOF_VERIFICATIONS) {
        budgetExceeded = true;
        break scan;
      }
      verifications += 1;

      const versionId = entries[position - 1]?.versionId;
      const result = await verifyProof({
        document: { versionId, proof },
        publicKey: fromPublicKeyMultibase(multikey),
        verificationMethod: proof.verificationMethod,
        expectedProofPurpose: 'assertionMethod',
        ...(options.now !== undefined ? { now: options.now } : {}),
      });
      if (result.verified) newestApproved.set(multikey, position);
      else {
        reject(
          `Witness proof for ${quoteUntrusted(versionId)} by ${didKeyFor(multikey)}: ` +
            quoteUntrusted(result.reason ?? 'did not verify'),
        );
      }
    }
  }
  if (suppressed > 0) rejected.push(`${suppressed} further witness proofs were ignored`);

  // The `did:key` form of each governing list is built once per list, not per
  // entry, because one list usually governs many consecutive entries.
  const idsOf = new Map<WitnessConfig, readonly string[]>();
  const checks: WitnessCheck[] = [];
  governing.forEach((config, index) => {
    if (config === undefined) return;
    const position = index + 1;
    const approvedBy = config.witnesses.filter((witness) => (newestApproved.get(witness) ?? 0) >= position);
    let witnesses = idsOf.get(config);
    if (witnesses === undefined) {
      witnesses = config.witnesses.map(didKeyFor);
      idsOf.set(config, witnesses);
    }
    checks.push({
      entry: position,
      versionId: entries[index]?.versionId ?? '',
      threshold: config.threshold,
      witnesses,
      approvedBy: approvedBy.map(didKeyFor),
      satisfied: approvedBy.length >= config.threshold,
    });
  });

  return { checks, rejected, budgetExceeded };
}
