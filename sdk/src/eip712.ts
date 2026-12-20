/**
 * Hardened, zero-extra-dependency EIP-712 Typed Data validator and hasher
 * (`arc_pq_signTypedData_v4`).
 *
 * Security invariants:
 *   - Trusted signer computes `keccak256(0x19 || 0x01 || domainSeparator || structHash)`
 *     independently from validated typed data; dApps cannot spoof the digest.
 *   - Strict prototype-pollution guards (`Object.create(null)` maps, banned
 *     `__proto__`/`constructor`/`prototype` names, own-property single-read snapshots).
 *   - Strict cycle detection, recursion depth cap, type/field/array/string bounds
 *     to prevent DoS in the MV3 background service worker and approval UI.
 *   - Exact Solidity EIP-712 atomic type checking (address, bool, string, bytes,
 *     bytes1..bytes32, uint8..uint256, int8..int256, fixed/dynamic arrays, structs).
 */

import { keccak_256 } from "@noble/hashes/sha3.js";
import { bytesToHex, concatBytes, hexToBytes, uint256Word } from "./encoding.js";
import type { HexString } from "./types.js";

export const MAX_EIP712_TYPES = 32 as const;
export const MAX_EIP712_FIELDS_PER_TYPE = 32 as const;
export const MAX_EIP712_DEPTH = 8 as const;
export const MAX_EIP712_ARRAY_LEN = 64 as const;
export const MAX_EIP712_STRING_BYTES = 4096 as const;
export const MAX_EIP712_DISPLAY_ROWS = 48 as const;

const BANNED_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const IDENT_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const HEX_EVEN_RE = /^0x([0-9a-fA-F]{2})*$/;
const INT_TYPE_RE = /^(u?)int(8|16|24|32|40|48|56|64|72|80|88|96|104|112|120|128|136|144|152|160|168|176|184|192|200|208|216|224|232|240|248|256)$/;
const FIXED_BYTES_RE = /^bytes([1-9]|[12][0-9]|3[0-2])$/;
const ARRAY_SUFFIX_RE = /^(.*)\[([0-9]*)\]$/;
const UINT_DECIMAL_RE = /^(0|[1-9][0-9]{0,77})$/;
const SINT_DECIMAL_RE = /^-?(0|[1-9][0-9]{0,77})$/;
const HEX_INT_RE = /^-?0x[0-9a-fA-F]{1,64}$/;

const EIP712_PREFIX = Uint8Array.from([0x19, 0x01]);
const utf8 = new TextEncoder();

const CANONICAL_DOMAIN_FIELDS: ReadonlyArray<readonly [string, string]> = [
  ["name", "string"],
  ["version", "string"],
  ["chainId", "uint256"],
  ["verifyingContract", "address"],
  ["salt", "bytes32"],
];
const DOMAIN_FIELD_TYPES: Readonly<Record<string, string>> = Object.freeze({
  name: "string",
  version: "string",
  chainId: "uint256",
  verifyingContract: "address",
  salt: "bytes32",
});

export interface Eip712TypeField {
  readonly name: string;
  readonly type: string;
}

export interface Eip712Domain {
  readonly name?: string;
  readonly version?: string;
  readonly chainId?: number | string | bigint;
  readonly verifyingContract?: HexString;
  readonly salt?: HexString;
}

export interface Eip712TypedData {
  readonly types: Readonly<Record<string, readonly Eip712TypeField[]>>;
  readonly primaryType: string;
  readonly domain: Eip712Domain;
  readonly message: Readonly<Record<string, unknown>>;
}

export interface ValidatedEip712Domain {
  readonly name?: string;
  readonly version?: string;
  readonly chainId?: string;
  readonly verifyingContract?: HexString;
  readonly salt?: HexString;
}

export interface Eip712DisplayRow {
  readonly path: string;
  readonly type: string;
  readonly value: string;
}

export interface ComputedEip712Digest {
  readonly primaryType: string;
  readonly domain: ValidatedEip712Domain;
  readonly domainSeparator: Uint8Array;
  readonly domainSeparatorHex: HexString;
  readonly structHash: Uint8Array;
  readonly structHashHex: HexString;
  readonly digest: Uint8Array;
  readonly digestHex: HexString;
  readonly encodedType: string;
  readonly displayRows: readonly Eip712DisplayRow[];
  readonly displayTruncated: boolean;
}

function ownRecord(raw: unknown, label: string): Record<string, unknown> {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error(`${label} must be a plain object`);
  }
  const src = raw as Record<string, unknown>;
  const copy: Record<string, unknown> = Object.create(null);
  for (const key of Object.keys(src)) {
    if (BANNED_KEYS.has(key)) {
      throw new Error(`${label} contains forbidden property key "${key}"`);
    }
    copy[key] = src[key];
  }
  return copy;
}

function stripArraySuffix(typeName: string): { base: string; arrayDims: Array<number | null> } {
  let cur = typeName;
  const dims: Array<number | null> = [];
  while (true) {
    const m = ARRAY_SUFFIX_RE.exec(cur);
    if (!m) break;
    const inner = m[1]!;
    const lenStr = m[2]!;
    if (dims.length >= 4) {
      throw new Error(`EIP-712 array nesting too deep in type "${typeName}"`);
    }
    if (lenStr === "") {
      dims.unshift(null);
    } else {
      const n = Number(lenStr);
      if (!Number.isInteger(n) || n <= 0 || n > MAX_EIP712_ARRAY_LEN) {
        throw new Error(`Invalid fixed array length in type "${typeName}"`);
      }
      dims.unshift(n);
    }
    cur = inner;
  }
  return { base: cur, arrayDims: dims };
}

function isAtomicEip712Type(typeName: string): boolean {
  if (
    typeName === "address" ||
    typeName === "bool" ||
    typeName === "string" ||
    typeName === "bytes" ||
    typeName === "uint" ||
    typeName === "int"
  ) {
    return true;
  }
  return INT_TYPE_RE.test(typeName) || FIXED_BYTES_RE.test(typeName);
}

function normalizeAtomicAlias(typeName: string): string {
  if (typeName === "uint") return "uint256";
  if (typeName === "int") return "int256";
  return typeName;
}

function parseIntegerValue(raw: unknown, unsigned: boolean, bits: number, label: string): bigint {
  let value: bigint;
  if (typeof raw === "bigint") {
    value = raw;
  } else if (typeof raw === "number") {
    if (!Number.isSafeInteger(raw)) {
      throw new Error(`${label} must be a safe integer (use decimal string for large integers)`);
    }
    value = BigInt(raw);
  } else if (typeof raw === "string") {
    const trimmed = raw.trim();
    if (unsigned) {
      if (UINT_DECIMAL_RE.test(trimmed)) {
        value = BigInt(trimmed);
      } else if (/^0x[0-9a-fA-F]{1,64}$/.test(trimmed)) {
        value = BigInt(trimmed);
      } else {
        throw new Error(`${label} must be a canonical unsigned integer`);
      }
    } else if (SINT_DECIMAL_RE.test(trimmed)) {
      value = BigInt(trimmed);
    } else if (HEX_INT_RE.test(trimmed)) {
      if (trimmed.startsWith("-")) {
        value = -BigInt(trimmed.slice(1));
      } else {
        value = BigInt(trimmed);
      }
    } else {
      throw new Error(`${label} must be a canonical signed integer`);
    }
  } else {
    throw new Error(`${label} must be an integer or numeric string`);
  }

  if (unsigned) {
    const max = (1n << BigInt(bits)) - 1n;
    if (value < 0n || value > max) {
      throw new Error(`${label} out of uint${bits} bounds`);
    }
    return value;
  }
  const min = -(1n << BigInt(bits - 1));
  const max = (1n << BigInt(bits - 1)) - 1n;
  if (value < min || value > max) {
    throw new Error(`${label} out of int${bits} bounds`);
  }
  return value;
}

function encodeSigned256Word(value: bigint): Uint8Array {
  const two256 = 1n << 256n;
  const wrapped = value < 0n ? two256 + value : value;
  return uint256Word(wrapped);
}

const FORBIDDEN_DOMAIN_CTRL_RE = /[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]/;

function sanitizeDisplayString(raw: string): string {
  const cleaned = raw.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u202a-\u202e\u2066-\u2069]/g, "");
  return cleaned.length > 220 ? `${cleaned.slice(0, 217)}...` : cleaned;
}

function parseTypesMap(
  rawTypes: unknown,
  domainObj: Record<string, unknown>,
): Record<string, Eip712TypeField[]> {
  const srcTypes = ownRecord(rawTypes, "typedData.types");
  const typeNames = Object.keys(srcTypes);
  if (typeNames.length === 0 || typeNames.length > MAX_EIP712_TYPES) {
    throw new Error(`typedData.types must define 1..${MAX_EIP712_TYPES} struct types`);
  }

  const out: Record<string, Eip712TypeField[]> = Object.create(null);
  for (const typeName of typeNames) {
    if (!IDENT_RE.test(typeName) || typeName.length > 64) {
      throw new Error(`Invalid EIP-712 type name "${typeName}"`);
    }
    const rawFields = srcTypes[typeName];
    if (!Array.isArray(rawFields) || rawFields.length > MAX_EIP712_FIELDS_PER_TYPE) {
      throw new Error(`Fields for type "${typeName}" must be an array of at most ${MAX_EIP712_FIELDS_PER_TYPE} entries`);
    }
    const seenFields = new Set<string>();
    const fields: Eip712TypeField[] = [];
    for (const rawField of rawFields) {
      const f = ownRecord(rawField, `types.${typeName}[]`);
      const name = f.name;
      const type = f.type;
      if (typeof name !== "string" || !IDENT_RE.test(name) || name.length > 64 || BANNED_KEYS.has(name)) {
        throw new Error(`Invalid field name in type "${typeName}"`);
      }
      if (seenFields.has(name)) {
        throw new Error(`Duplicate field "${name}" in type "${typeName}"`);
      }
      seenFields.add(name);
      if (typeof type !== "string" || type.length === 0 || type.length > 96) {
        throw new Error(`Invalid field type for "${typeName}.${name}"`);
      }
      fields.push({ name, type });
    }
    out[typeName] = fields;
  }

  // Derive canonical EIP712Domain type if omitted, or strictly validate if provided.
  if (!out.EIP712Domain) {
    const derived: Eip712TypeField[] = [];
    for (const [fieldName, fieldType] of CANONICAL_DOMAIN_FIELDS) {
      if (domainObj[fieldName] !== undefined) {
        derived.push({ name: fieldName, type: fieldType });
      }
    }
    out.EIP712Domain = derived;
  } else {
    for (const f of out.EIP712Domain) {
      const expected = DOMAIN_FIELD_TYPES[f.name];
      if (!expected) {
        throw new Error(`Unsupported EIP712Domain field "${f.name}"`);
      }
      if (normalizeAtomicAlias(f.type) !== expected) {
        throw new Error(`EIP712Domain.${f.name} must have type "${expected}", got "${f.type}"`);
      }
    }
  }

  // Verify all referenced struct types exist.
  for (const typeName of Object.keys(out)) {
    for (const field of out[typeName]!) {
      const { base } = stripArraySuffix(field.type);
      if (!isAtomicEip712Type(base) && !out[base]) {
        throw new Error(`Unknown referenced EIP-712 type "${base}" in "${typeName}.${field.name}"`);
      }
    }
  }

  return out;
}

function collectDependencies(
  primaryType: string,
  types: Record<string, Eip712TypeField[]>,
): string[] {
  const visited = new Set<string>();
  const visiting = new Set<string>();

  function dfs(typeName: string, depth: number): void {
    if (depth > MAX_EIP712_DEPTH) {
      throw new Error(`EIP-712 type hierarchy exceeds max depth (${MAX_EIP712_DEPTH})`);
    }
    if (visiting.has(typeName)) {
      throw new Error(`Cyclic EIP-712 struct dependency involving "${typeName}"`);
    }
    if (visited.has(typeName)) return;
    const fields = types[typeName];
    if (!fields) {
      throw new Error(`Unknown EIP-712 struct type "${typeName}"`);
    }
    visiting.add(typeName);
    for (const f of fields) {
      const { base } = stripArraySuffix(f.type);
      if (!isAtomicEip712Type(base)) {
        dfs(base, depth + 1);
      }
    }
    visiting.delete(typeName);
    visited.add(typeName);
  }

  dfs(primaryType, 0);
  const deps = Array.from(visited).filter((t) => t !== primaryType).sort();
  return [primaryType, ...deps];
}

export function encodeEip712Type(
  primaryType: string,
  types: Record<string, Eip712TypeField[]>,
): string {
  const ordered = collectDependencies(primaryType, types);
  return ordered
    .map((typeName) => {
      const fields = types[typeName]!;
      return `${typeName}(${fields.map((f) => `${f.type} ${f.name}`).join(",")})`;
    })
    .join("");
}

function encodeValue(args: {
  typeName: string;
  value: unknown;
  types: Record<string, Eip712TypeField[]>;
  path: string;
  depth: number;
  displayRows: Eip712DisplayRow[];
  recordDisplay: boolean;
  truncatedRef: { truncated: boolean };
}): Uint8Array {
  const { typeName, value, types, path, depth, displayRows, recordDisplay, truncatedRef } = args;
  if (depth > MAX_EIP712_DEPTH) {
    throw new Error(`EIP-712 message nesting exceeds max depth (${MAX_EIP712_DEPTH})`);
  }

  const pushRow = (displayValue: string) => {
    if (!recordDisplay) return;
    if (displayRows.length >= MAX_EIP712_DISPLAY_ROWS) {
      truncatedRef.truncated = true;
      return;
    }
    displayRows.push({
      path,
      type: typeName,
      value: sanitizeDisplayString(displayValue),
    });
  };

  // Array type (T[] or T[k])
  const arrMatch = ARRAY_SUFFIX_RE.exec(typeName);
  if (arrMatch) {
    const elemType = arrMatch[1]!;
    const fixedLenStr = arrMatch[2]!;
    if (!Array.isArray(value)) {
      throw new Error(`${path} must be an array for type ${typeName}`);
    }
    if (value.length > MAX_EIP712_ARRAY_LEN) {
      throw new Error(`${path} exceeds max EIP-712 array length (${MAX_EIP712_ARRAY_LEN})`);
    }
    if (fixedLenStr !== "") {
      const expectedLen = Number(fixedLenStr);
      if (value.length !== expectedLen) {
        throw new Error(`${path} must have exactly ${expectedLen} elements for ${typeName}`);
      }
    }
    if (value.length === 0) {
      pushRow("[]");
      return keccak_256(new Uint8Array(0));
    }
    const encodedElems = value.map((item, idx) =>
      encodeValue({
        typeName: elemType,
        value: item,
        types,
        path: `${path}[${idx}]`,
        depth: depth + 1,
        displayRows,
        recordDisplay,
        truncatedRef,
      }),
    );
    return keccak_256(concatBytes(...encodedElems));
  }

  // Struct type
  if (types[typeName]) {
    return hashStructInternal({
      structName: typeName,
      value,
      types,
      prefixPath: path,
      depth: depth + 1,
      displayRows,
      recordDisplay,
      truncatedRef,
    });
  }

  const normalized = normalizeAtomicAlias(typeName);

  if (normalized === "string") {
    if (typeof value !== "string") {
      throw new Error(`${path} must be a string`);
    }
    const encoded = utf8.encode(value);
    if (encoded.length > MAX_EIP712_STRING_BYTES) {
      throw new Error(`${path} exceeds max string byte length (${MAX_EIP712_STRING_BYTES})`);
    }
    pushRow(value);
    return keccak_256(encoded);
  }

  if (normalized === "bytes") {
    if (typeof value !== "string" || !HEX_EVEN_RE.test(value)) {
      throw new Error(`${path} must be an even-length 0x hex string`);
    }
    const raw = hexToBytes(value, path);
    if (raw.length > MAX_EIP712_STRING_BYTES) {
      throw new Error(`${path} exceeds max bytes length (${MAX_EIP712_STRING_BYTES})`);
    }
    pushRow(`${value.toLowerCase()} (${raw.length} B)`);
    return keccak_256(raw);
  }

  if (normalized === "address") {
    if (typeof value !== "string" || !ADDRESS_RE.test(value)) {
      throw new Error(`${path} must be a valid 20-byte 0x address`);
    }
    const raw = hexToBytes(value, path);
    const word = new Uint8Array(32);
    word.set(raw, 12);
    pushRow(value.toLowerCase());
    return word;
  }

  if (normalized === "bool") {
    if (typeof value !== "boolean") {
      throw new Error(`${path} must be a boolean`);
    }
    pushRow(value ? "true" : "false");
    return uint256Word(value ? 1n : 0n);
  }

  const fixedBytesMatch = FIXED_BYTES_RE.exec(normalized);
  if (fixedBytesMatch) {
    const size = Number(fixedBytesMatch[1]!);
    if (typeof value !== "string" || !HEX_EVEN_RE.test(value)) {
      throw new Error(`${path} must be a 0x hex string of ${size} bytes`);
    }
    const raw = hexToBytes(value, path);
    if (raw.length !== size) {
      throw new Error(`${path} must be exactly ${size} bytes for ${normalized}, got ${raw.length}`);
    }
    const word = new Uint8Array(32);
    word.set(raw, 0); // Solidity fixed bytesN are right-padded with zeros
    pushRow(value.toLowerCase());
    return word;
  }

  const intMatch = INT_TYPE_RE.exec(normalized);
  if (intMatch) {
    const unsigned = intMatch[1] === "u";
    const bits = Number(intMatch[2]!);
    const parsed = parseIntegerValue(value, unsigned, bits, path);
    pushRow(parsed.toString());
    return unsigned ? uint256Word(parsed) : encodeSigned256Word(parsed);
  }

  throw new Error(`Unsupported EIP-712 type "${typeName}" at ${path}`);
}

function hashStructInternal(args: {
  structName: string;
  value: unknown;
  types: Record<string, Eip712TypeField[]>;
  prefixPath: string;
  depth: number;
  displayRows: Eip712DisplayRow[];
  recordDisplay: boolean;
  truncatedRef: { truncated: boolean };
}): Uint8Array {
  const { structName, value, types, prefixPath, depth, displayRows, recordDisplay, truncatedRef } = args;
  const fields = types[structName];
  if (!fields) {
    throw new Error(`Unknown EIP-712 struct "${structName}"`);
  }
  const obj = ownRecord(value, prefixPath || structName);
  const typeString = encodeEip712Type(structName, types);
  const typeHash = keccak_256(utf8.encode(typeString));

  const chunks: Uint8Array[] = [typeHash];
  for (const field of fields) {
    if (!(field.name in obj) || obj[field.name] === undefined) {
      throw new Error(`Missing required EIP-712 field "${prefixPath ? `${prefixPath}.${field.name}` : field.name}"`);
    }
    const fieldPath = prefixPath ? `${prefixPath}.${field.name}` : field.name;
    chunks.push(
      encodeValue({
        typeName: field.type,
        value: obj[field.name],
        types,
        path: fieldPath,
        depth,
        displayRows,
        recordDisplay,
        truncatedRef,
      }),
    );
  }

  return keccak_256(concatBytes(...chunks));
}

function parseValidatedDomain(
  rawDomain: Record<string, unknown>,
  domainFields: Eip712TypeField[],
): ValidatedEip712Domain {
  const allowedInType = new Set(domainFields.map((f) => f.name));
  for (const k of Object.keys(rawDomain)) {
    if (rawDomain[k] !== undefined && !DOMAIN_FIELD_TYPES[k]) {
      throw new Error(`Unknown EIP712Domain field "${k}"`);
    }
    if (rawDomain[k] !== undefined && !allowedInType.has(k)) {
      throw new Error(`EIP712Domain value "${k}" is not declared in types.EIP712Domain`);
    }
  }
  const out: {
    name?: string;
    version?: string;
    chainId?: string;
    verifyingContract?: HexString;
    salt?: HexString;
  } = {};
  for (const f of domainFields) {
    const val = rawDomain[f.name];
    if (val === undefined) {
      throw new Error(`Missing EIP712Domain field "${f.name}" declared in types.EIP712Domain`);
    }
    if (f.name === "name" && typeof val === "string") {
      if (FORBIDDEN_DOMAIN_CTRL_RE.test(val)) {
        throw new Error('EIP712Domain.name contains forbidden control character');
      }
      out.name = sanitizeDisplayString(val);
    } else if (f.name === "version" && typeof val === "string") {
      if (FORBIDDEN_DOMAIN_CTRL_RE.test(val)) {
        throw new Error('EIP712Domain.version contains forbidden control character');
      }
      out.version = sanitizeDisplayString(val);
    } else if (f.name === "chainId") {
      out.chainId = parseIntegerValue(val, true, 256, "domain.chainId").toString();
    } else if (f.name === "verifyingContract" && typeof val === "string" && ADDRESS_RE.test(val)) {
      out.verifyingContract = val.toLowerCase() as HexString;
    } else if (f.name === "salt" && typeof val === "string" && HEX_EVEN_RE.test(val)) {
      out.salt = val.toLowerCase() as HexString;
    }
  }
  return out;
}

/**
 * Accepts either a parsed `Eip712TypedData` object or a canonical JSON string
 * (matching MetaMask `eth_signTypedData_v4`), validates every field strictly,
 * and returns the 32-byte EIP-712 digest plus safe display rows.
 */
export function computeEip712Digest(input: Eip712TypedData | string): ComputedEip712Digest {
  let raw: unknown = input;
  if (typeof input === "string") {
    if (input.length > 65_536) {
      throw new Error("EIP-712 JSON payload exceeds 64 KiB limit");
    }
    try {
      raw = JSON.parse(input);
    } catch {
      throw new Error("Invalid EIP-712 JSON string");
    }
  }

  const root = ownRecord(raw, "typedData");
  const primaryType = root.primaryType;
  if (
    typeof primaryType !== "string" ||
    !IDENT_RE.test(primaryType) ||
    primaryType === "EIP712Domain"
  ) {
    throw new Error("typedData.primaryType must be a valid non-domain struct name");
  }

  const domainObj = ownRecord(root.domain, "typedData.domain");
  const messageObj = ownRecord(root.message, "typedData.message");
  const types = parseTypesMap(root.types, domainObj);

  if (!types[primaryType]) {
    throw new Error(`typedData.primaryType "${primaryType}" is not defined in typedData.types`);
  }

  const validatedDomain = parseValidatedDomain(domainObj, types.EIP712Domain!);
  const encodedType = encodeEip712Type(primaryType, types);
  const dummyRows: Eip712DisplayRow[] = [];
  const dummyTrunc = { truncated: false };
  const domainSeparator = hashStructInternal({
    structName: "EIP712Domain",
    value: domainObj,
    types,
    prefixPath: "domain",
    depth: 0,
    displayRows: dummyRows,
    recordDisplay: false,
    truncatedRef: dummyTrunc,
  });

  const displayRows: Eip712DisplayRow[] = [];
  const truncatedRef = { truncated: false };
  const structHash = hashStructInternal({
    structName: primaryType,
    value: messageObj,
    types,
    prefixPath: "",
    depth: 0,
    displayRows,
    recordDisplay: true,
    truncatedRef,
  });

  const digest = keccak_256(concatBytes(EIP712_PREFIX, domainSeparator, structHash));

  return {
    primaryType,
    domain: validatedDomain,
    domainSeparator,
    domainSeparatorHex: bytesToHex(domainSeparator),
    structHash,
    structHashHex: bytesToHex(structHash),
    digest,
    digestHex: bytesToHex(digest),
    encodedType,
    displayRows,
    displayTruncated: truncatedRef.truncated,
  };
}
