/**
 * FerroSeal (.epkg) TypeScript / Node.js C-ABI Types & Experimental Helpers.
 *
 * NOTE: Native Node-API (N-API) C-ABI bindings are not yet wired into this module.
 * For production JavaScript/TypeScript encryption in browsers or Node.js today,
 * use the `ferroseal-wasm` WebAssembly package (`crates/ferroseal-wasm`).
 */

import * as vm from 'vm';

export enum EpkgCipherSuite {
  Aes256Gcm = 1,
  ChaCha20Poly1305 = 2,
}

export enum EpkgErrorCode {
  Ok = 0,
  ErrNullPointer = -1,
  ErrAuthFailure = -2,
  ErrInvalidParam = -3,
  ErrIo = -4,
  ErrCrypto = -5,
  ErrBufferTooSmall = -6,
}

/**
 * Best-effort buffer zeroization helper for mutable Node.js `Buffer` / `Uint8Array` views.
 * Note: JavaScript `string` values in V8 are immutable and cannot be deterministically wiped.
 */
export function zeroizeBuffer(buf: Buffer | Uint8Array): void {
  buf.fill(0);
}

export interface EpkgOptions {
  cipher?: EpkgCipherSuite;
  chunkSize?: number;
  memoryKib?: number;
  iterations?: number;
  parallelism?: number;
}

export interface PackageEntry {
  path: string;
  offset: number;
  size: number;
  is_dir: boolean;
  is_package: boolean;
}

export interface PackageManifest {
  version: number;
  root_name: string;
  entries: PackageEntry[];
}

/**
 * Experimental helper for evaluating already-trusted decrypted JavaScript payloads
 * inside a Node.js `vm` context.
 *
 * SECURITY WARNING: Node.js `node:vm` is NOT a security sandbox and must NEVER be
 * used to execute untrusted code. Host capabilities (`require`, `process`) are not
 * exposed by default; pass only the minimal explicit globals you intend to share.
 */
export class InMemoryModuleRunner {
  public static runTrustedInContext(
    codeBuffer: Buffer,
    filename: string,
    contextGlobals: Record<string, unknown> = {}
  ): unknown {
    let source = codeBuffer.toString('utf-8');
    // Best-effort wipe of the raw caller buffer; note V8's temporary `source` string is immutable.
    zeroizeBuffer(codeBuffer);

    const script = new vm.Script(source, {
      filename: `<epkg:${filename}>`,
    });
    source = '';

    const moduleObj: { exports: unknown } = { exports: {} };
    const context = vm.createContext({
      module: moduleObj,
      exports: moduleObj.exports,
      ...contextGlobals,
    });

    script.runInContext(context);
    return moduleObj.exports;
  }
}
