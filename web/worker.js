// Dedicated Web Worker executing all Rust WebAssembly cryptography off the UI main thread
// so Argon2id KDF and large-file AEAD operations never freeze browser rendering or input.

import init, {
  decrypt_bytes,
  encrypt_bytes,
  generate_pq_keypair,
  generate_x25519_keypair,
  inspect_bytes,
  quorum_reconstruct,
  quorum_split,
  verify_bytes,
  version,
} from "./pkg/ferroseal_wasm.js";

let initPromise = null;

async function ensureInit() {
  if (!initPromise) {
    initPromise = init().then(() => version());
  }
  return initPromise;
}

self.addEventListener("message", async (event) => {
  const { id, op, payload } = event.data || {};
  try {
    const ver = await ensureInit();
    switch (op) {
      case "init": {
        self.postMessage({ id, ok: true, result: { version: ver } });
        return;
      }
      case "inspect": {
        const bytes = new Uint8Array(payload.buffer);
        const json = inspect_bytes(bytes);
        self.postMessage({ id, ok: true, result: json });
        return;
      }
      case "encrypt": {
        const bytes = new Uint8Array(payload.buffer);
        const sealed = encrypt_bytes(
          bytes,
          payload.passphrase,
          payload.recipient,
          payload.cipher,
          payload.kdfMemoryKib
        );
        const outBuf = sealed.buffer.slice(
          sealed.byteOffset,
          sealed.byteOffset + sealed.byteLength
        );
        self.postMessage({ id, ok: true, result: outBuf }, [outBuf]);
        return;
      }
      case "decrypt": {
        const bytes = new Uint8Array(payload.buffer);
        const plain = decrypt_bytes(
          bytes,
          payload.passphrase,
          payload.secretKey,
          payload.sharesJson
        );
        const outBuf = plain.buffer.slice(
          plain.byteOffset,
          plain.byteOffset + plain.byteLength
        );
        self.postMessage({ id, ok: true, result: outBuf }, [outBuf]);
        return;
      }
      case "verify": {
        const bytes = new Uint8Array(payload.buffer);
        const json = verify_bytes(
          bytes,
          payload.passphrase,
          payload.secretKey,
          payload.sharesJson
        );
        self.postMessage({ id, ok: true, result: json });
        return;
      }
      case "genPq": {
        self.postMessage({ id, ok: true, result: generate_pq_keypair() });
        return;
      }
      case "genX25519": {
        self.postMessage({ id, ok: true, result: generate_x25519_keypair() });
        return;
      }
      case "quorumSplit": {
        const json = quorum_split(payload.m, payload.n, payload.secretHex);
        self.postMessage({ id, ok: true, result: json });
        return;
      }
      case "quorumReconstruct": {
        const json = quorum_reconstruct(payload.sharesJson);
        self.postMessage({ id, ok: true, result: json });
        return;
      }
      default:
        throw new Error(`Unknown worker operation: ${op}`);
    }
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    self.postMessage({ id, ok: false, error: message });
  }
});
