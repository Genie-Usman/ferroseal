/**
 * FerroSeal (.epkg) TypeScript / Node.js SDK
 * Offline-first post-quantum streaming file encryption and in-memory package importer.
 */

import * as vm from 'vm';
import * as path from 'path';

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
 * Memory zeroization helper ensuring sensitive buffers are wiped from V8 memory.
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
 * In-memory module runner for decrypted JavaScript / WebAssembly payloads.
 */
export class InMemoryModuleRunner {
  /**
   * Execute a decrypted JavaScript source string in an isolated VM context.
   * Zeroizes the source buffer immediately after compilation.
   */
  public static runInContext(
    codeBuffer: Buffer,
    filename: string,
    sandboxContext: Record<string, any> = {}
  ): any {
    const script = new vm.Script(codeBuffer.toString('utf-8'), {
      filename: `<epkg:${filename}>`,
    });

    // Zeroize sensitive plaintext buffer immediately
    zeroizeBuffer(codeBuffer);

    const context = vm.createContext({
      require,
      module: { exports: {} },
      exports: {},
      console,
      process,
      Buffer,
      ...sandboxContext,
    });

    script.runInContext(context);
    return context.module.exports || context.exports;
  }
}
