const $ = (id) => document.getElementById(id);

// Maximum container header size is 64 KiB + 10-byte framing prefix; slicing only this prefix
// keeps Inspect O(1) even for multi-gigabyte .epkg files.
const MAX_HEADER_SLICE_BYTES = 64 * 1024 + 10;
// Soft cap for single-buffer browser WASM encryption/decryption to prevent tab OOM crashes.
const MAX_BROWSER_FILE_BYTES = 256 * 1024 * 1024;

let wasmReady = false;
let selectedEncFile = null;
let selectedDecFile = null;
let selectedInspFile = null;

// Dedicated module Web Worker keeps Argon2id & AEAD crypto completely off the UI main thread.
const worker = new Worker(new URL("./worker.js", import.meta.url), { type: "module" });
let nextReqId = 1;
const pending = new Map();

worker.addEventListener("message", (event) => {
  const { id, ok, result, error } = event.data || {};
  const entry = pending.get(id);
  if (!entry) return;
  pending.delete(id);
  if (ok) entry.resolve(result);
  else entry.reject(new Error(error || "Worker error"));
});

worker.addEventListener("error", (err) => {
  for (const entry of pending.values()) {
    entry.reject(new Error(err.message || "WASM worker crashed"));
  }
  pending.clear();
});

function callWorker(op, payload = {}, transfer = []) {
  const id = nextReqId++;
  return new Promise((resolve, reject) => {
    pending.set(id, { resolve, reject });
    worker.postMessage({ id, op, payload }, transfer);
  });
}

function formatBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes === 0) return "0 B";
  const units = ["B", "KB", "MB", "GB"];
  const i = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  return `${(bytes / 1024 ** i).toFixed(i === 0 ? 0 : 2)} ${units[i]}`;
}

function escapeHtml(str) {
  return String(str)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function showResult(el, ok, html) {
  el.className = `result ${ok ? "ok" : "err"}`;
  el.innerHTML = html;
  el.classList.remove("hidden");
}

function parseSharesTextarea(el) {
  const lines = el.value
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter((s) => s.length > 0 && !s.startsWith("#"));
  return lines.length > 0 ? JSON.stringify(lines) : undefined;
}

function downloadBlob(bytes, filename) {
  const blob = new Blob([bytes], { type: "application/octet-stream" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function withBusyButton(btn, busyLabel, fn) {
  const orig = btn.textContent;
  btn.disabled = true;
  btn.textContent = busyLabel;
  try {
    return await fn();
  } finally {
    btn.disabled = false;
    btn.textContent = orig;
  }
}

function switchTab(name) {
  document.querySelectorAll(".tab").forEach((btn) => {
    const active = btn.dataset.tab === name;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-selected", String(active));
  });
  document.querySelectorAll(".panel").forEach((panel) => {
    panel.classList.toggle("active", panel.id === `panel-${name}`);
  });
}

document.querySelectorAll(".tab").forEach((btn) => {
  btn.addEventListener("click", () => switchTab(btn.dataset.tab));
});

function wireDropzone(zoneEl, inputEl, onFile) {
  inputEl.addEventListener("change", () => {
    if (inputEl.files && inputEl.files[0]) onFile(inputEl.files[0]);
  });
  ["dragenter", "dragover"].forEach((ev) => {
    zoneEl.addEventListener(ev, (e) => {
      e.preventDefault();
      zoneEl.classList.add("dragover");
    });
  });
  ["dragleave", "drop"].forEach((ev) => {
    zoneEl.addEventListener(ev, (e) => {
      e.preventDefault();
      zoneEl.classList.remove("dragover");
    });
  });
  zoneEl.addEventListener("drop", (e) => {
    const file = e.dataTransfer?.files?.[0];
    if (file) onFile(file);
  });
}

wireDropzone($("encDropzone"), $("encFile"), (file) => {
  selectedEncFile = file;
  $("encFileInfo").textContent = `Selected: ${file.name} (${formatBytes(file.size)})`;
  $("btnClearEncFile").classList.remove("hidden");
});

$("btnClearEncFile").addEventListener("click", () => {
  selectedEncFile = null;
  $("encFile").value = "";
  $("encFileInfo").textContent = "Or type plaintext below if no file is selected";
  $("btnClearEncFile").classList.add("hidden");
});

wireDropzone($("decDropzone"), $("decFile"), (file) => {
  selectedDecFile = file;
  $("decFileInfo").textContent = `Selected: ${file.name} (${formatBytes(file.size)})`;
  $("btnClearDecFile").classList.remove("hidden");
});

$("btnClearDecFile").addEventListener("click", () => {
  selectedDecFile = null;
  $("decFile").value = "";
  $("decFileInfo").textContent = "Supports both uncompressed and Zstd-compressed containers";
  $("btnClearDecFile").classList.add("hidden");
});

wireDropzone($("inspDropzone"), $("inspFile"), async (file) => {
  selectedInspFile = file;
  $("inspFileInfo").textContent = `Selected: ${file.name} (${formatBytes(file.size)})`;
  $("btnClearInspFile").classList.remove("hidden");
  if (!wasmReady) return;
  try {
    // O(1) header inspect: slice at most 64 KiB + 10 B instead of loading multi-GB files into RAM
    const headerBuf = await file.slice(0, MAX_HEADER_SLICE_BYTES).arrayBuffer();
    const infoJson = await callWorker("inspect", { buffer: headerBuf }, [headerBuf]);
    const info = JSON.parse(infoJson);
    const slots = (info.recipients || [])
      .map(
        (s) =>
          `[${escapeHtml(s.slot_index)}] ${escapeHtml(s.slot_type)} (${escapeHtml(s.recipient_id)})`
      )
      .join("<br/>");
    showResult(
      $("inspHeaderOut"),
      true,
      `<div class="kv-grid">` +
        `<div class="kv-key">Format Version</div><div class="mono">v${escapeHtml(info.container_version)}</div>` +
        `<div class="kv-key">File ID</div><div class="mono">${escapeHtml(info.file_id)}</div>` +
        `<div class="kv-key">Cipher Suite</div><div class="mono">${escapeHtml(info.cipher_suite)}</div>` +
        `<div class="kv-key">Compression</div><div class="mono">${escapeHtml(info.compression)}</div>` +
        `<div class="kv-key">Chunk Size</div><div class="mono">${formatBytes(info.chunk_size)}</div>` +
        `<div class="kv-key">Argon2id KDF</div><div class="mono">${escapeHtml(info.kdf_memory_kib)} KiB, t=${escapeHtml(info.kdf_iterations)}, p=${escapeHtml(info.kdf_parallelism)}</div>` +
        `<div class="kv-key">Recipient Slots</div><div class="mono">${slots || "None"}</div>` +
        `<div class="kv-key">Quorum Slots</div><div class="mono">${escapeHtml(info.quorum_slots_count)}</div>` +
        `</div>`
    );
  } catch (err) {
    showResult($("inspHeaderOut"), false, `Header inspection failed: ${escapeHtml(err.message || err)}`);
  }
});

$("btnClearInspFile").addEventListener("click", () => {
  selectedInspFile = null;
  $("inspFile").value = "";
  $("inspFileInfo").textContent = "Reads only the first 64 KiB header (instant even for multi-GB files)";
  $("btnClearInspFile").classList.add("hidden");
  $("inspHeaderOut").classList.add("hidden");
  $("verResult").classList.add("hidden");
});

$("btnEncrypt").addEventListener("click", async () => {
  const resEl = $("encResult");
  if (!wasmReady) {
    showResult(resEl, false, "WASM engine is still loading.");
    return;
  }

  const pass = $("encPass").value || undefined;
  const passConfirm = $("encPassConfirm").value || "";
  if (pass && pass !== passConfirm) {
    showResult(resEl, false, "Passphrase confirmation does not match.");
    return;
  }

  if (selectedEncFile && selectedEncFile.size > MAX_BROWSER_FILE_BYTES) {
    showResult(
      resEl,
      false,
      `File (${formatBytes(selectedEncFile.size)}) exceeds browser in-memory limit (${formatBytes(MAX_BROWSER_FILE_BYTES)}). Use the native FerroSeal CLI or Desktop app for O(1) multi-GB streaming.`
    );
    return;
  }

  await withBusyButton($("btnEncrypt"), "Encrypting in Worker…", async () => {
    try {
      let buffer;
      let inputLen;
      let outName;
      if (selectedEncFile) {
        buffer = await selectedEncFile.arrayBuffer();
        inputLen = buffer.byteLength;
        outName = `${selectedEncFile.name}.epkg`;
      } else {
        const text = $("encText").value;
        if (!text) {
          showResult(resEl, false, "Select a file or enter plaintext to encrypt.");
          return;
        }
        const encoded = new TextEncoder().encode(text);
        buffer = encoded.buffer.slice(encoded.byteOffset, encoded.byteOffset + encoded.byteLength);
        inputLen = encoded.byteLength;
        outName = "secret.txt.epkg";
      }

      const recipient = $("encRecipient").value.trim() || undefined;
      const cipher = $("encCipher").value;

      const t0 = performance.now();
      const outBuf = await callWorker(
        "encrypt",
        { buffer, passphrase: pass, recipient, cipher, kdfMemoryKib: undefined },
        [buffer]
      );
      const sealed = new Uint8Array(outBuf);
      const ms = (performance.now() - t0).toFixed(1);

      downloadBlob(sealed, outName);
      showResult(
        resEl,
        true,
        `<strong>Encrypted in ${ms} ms (100% locally in Web Worker)</strong><br/>` +
          `Input: <code>${formatBytes(inputLen)}</code> → Output: <code>${escapeHtml(outName)}</code> (${formatBytes(sealed.length)})`
      );
    } catch (err) {
      showResult(resEl, false, `Encryption failed: ${escapeHtml(err.message || err)}`);
    }
  });
});

$("btnDecrypt").addEventListener("click", async () => {
  const resEl = $("decResult");
  if (!wasmReady) {
    showResult(resEl, false, "WASM engine is still loading.");
    return;
  }
  if (!selectedDecFile) {
    showResult(resEl, false, "Select an .epkg file first.");
    return;
  }
  if (selectedDecFile.size > MAX_BROWSER_FILE_BYTES) {
    showResult(
      resEl,
      false,
      `Container (${formatBytes(selectedDecFile.size)}) exceeds browser in-memory limit (${formatBytes(MAX_BROWSER_FILE_BYTES)}). Use the native FerroSeal CLI or Desktop app for O(1) multi-GB streaming.`
    );
    return;
  }

  await withBusyButton($("btnDecrypt"), "Decrypting in Worker…", async () => {
    try {
      const buffer = await selectedDecFile.arrayBuffer();
      const pass = $("decPass").value || undefined;
      const secretKey = $("decSecret").value.trim() || undefined;
      const sharesJson = parseSharesTextarea($("decShares"));

      const t0 = performance.now();
      const outBuf = await callWorker(
        "decrypt",
        { buffer, passphrase: pass, secretKey, sharesJson },
        [buffer]
      );
      const plain = new Uint8Array(outBuf);
      const ms = (performance.now() - t0).toFixed(1);

      const outName = selectedDecFile.name.endsWith(".epkg")
        ? selectedDecFile.name.slice(0, -5)
        : `${selectedDecFile.name}.dec`;

      downloadBlob(plain, outName);
      let preview = "";
      if (plain.length <= 2048) {
        try {
          const decoded = new TextDecoder("utf-8", { fatal: true }).decode(plain);
          preview = `<br/>Preview: <code>${escapeHtml(decoded.slice(0, 240))}</code>`;
        } catch {
          // Binary file, skip text preview
        }
      }
      showResult(
        resEl,
        true,
        `<strong>Authenticated &amp; decrypted in ${ms} ms</strong><br/>` +
          `Downloaded <code>${escapeHtml(outName)}</code> (${formatBytes(plain.length)})${preview}`
      );
    } catch (err) {
      showResult(resEl, false, `Decryption failed: ${escapeHtml(err.message || err)}`);
    }
  });
});

$("btnVerify").addEventListener("click", async () => {
  const resEl = $("verResult");
  if (!wasmReady || !selectedInspFile) {
    showResult(resEl, false, "Select an .epkg file above first.");
    return;
  }
  if (selectedInspFile.size > MAX_BROWSER_FILE_BYTES) {
    showResult(
      resEl,
      false,
      `Container (${formatBytes(selectedInspFile.size)}) exceeds browser in-memory limit (${formatBytes(MAX_BROWSER_FILE_BYTES)}). Use the native CLI for multi-GB verification.`
    );
    return;
  }

  await withBusyButton($("btnVerify"), "Verifying in Worker…", async () => {
    try {
      const buffer = await selectedInspFile.arrayBuffer();
      const pass = $("verPass").value || undefined;
      const secretKey = $("verSecret").value.trim() || undefined;
      const sharesJson = parseSharesTextarea($("verShares"));

      const reportJson = await callWorker(
        "verify",
        { buffer, passphrase: pass, secretKey, sharesJson },
        [buffer]
      );
      const report = JSON.parse(reportJson);
      showResult(
        resEl,
        true,
        `<strong>Integrity verified (Header-MAC + all AEAD chunk tags valid)</strong><br/>` +
          `Chunks: <code>${escapeHtml(report.total_chunks)}</code> • ` +
          `Ciphertext: <code>${formatBytes(report.ciphertext_bytes)}</code> • ` +
          `Cipher: <code>${escapeHtml(report.cipher_suite)}</code> • ` +
          `Compression: <code>${escapeHtml(report.compression)}</code>`
      );
    } catch (err) {
      showResult(resEl, false, `Verification failed: ${escapeHtml(err.message || err)}`);
    }
  });
});

$("btnGenPq").addEventListener("click", async () => {
  if (!wasmReady) return;
  await withBusyButton($("btnGenPq"), "Generating…", async () => {
    try {
      const kp = JSON.parse(await callWorker("genPq"));
      $("keyPub").value = kp.public_key;
      $("keySec").value = kp.secret_key;
      showResult(
        $("keyResult"),
        true,
        "Generated Hybrid Post-Quantum (<code>X25519 + ML-KEM-768</code>) keypair locally in memory."
      );
    } catch (err) {
      showResult($("keyResult"), false, `Key generation failed: ${escapeHtml(err.message || err)}`);
    }
  });
});

$("btnGenX25519").addEventListener("click", async () => {
  if (!wasmReady) return;
  await withBusyButton($("btnGenX25519"), "Generating…", async () => {
    try {
      const kp = JSON.parse(await callWorker("genX25519"));
      $("keyPub").value = kp.public_key;
      $("keySec").value = kp.secret_key;
      showResult($("keyResult"), true, "Generated classical <code>X25519</code> keypair locally in memory.");
    } catch (err) {
      showResult($("keyResult"), false, `Key generation failed: ${escapeHtml(err.message || err)}`);
    }
  });
});

$("btnUseInEncrypt").addEventListener("click", () => {
  const pub = $("keyPub").value.trim();
  if (!pub) return;
  $("encRecipient").value = pub;
  switchTab("encrypt");
});

$("btnCopyPub").addEventListener("click", async () => {
  if ($("keyPub").value) await navigator.clipboard.writeText($("keyPub").value);
});

$("btnCopySec").addEventListener("click", async () => {
  if ($("keySec").value) await navigator.clipboard.writeText($("keySec").value);
});

$("btnQuorumSplit").addEventListener("click", async () => {
  const resEl = $("quorumResult");
  if (!wasmReady) return;
  const m = Number($("quorumM").value);
  const n = Number($("quorumN").value);
  if (!Number.isInteger(m) || !Number.isInteger(n) || m < 2 || m > 255 || n < m || n > 255) {
    showResult(resEl, false, "Threshold M and total shares N must be integers with 2 <= M <= N <= 255.");
    return;
  }

  await withBusyButton($("btnQuorumSplit"), "Splitting…", async () => {
    try {
      const secretHex = $("quorumSecret").value.trim() || undefined;
      const resp = JSON.parse(await callWorker("quorumSplit", { m, n, secretHex }));
      $("quorumShares").value = resp.shares.join("\n");
      showResult(
        resEl,
        true,
        `<strong>Split secret into ${escapeHtml(resp.threshold_m)}-of-${escapeHtml(resp.total_shares_n)} shares</strong><br/>` +
          `Master Secret (hex): <code>${escapeHtml(resp.secret_hex)}</code>`
      );
    } catch (err) {
      showResult(resEl, false, `Quorum split failed: ${escapeHtml(err.message || err)}`);
    }
  });
});

$("btnQuorumReconstruct").addEventListener("click", async () => {
  const resEl = $("quorumResult");
  if (!wasmReady) return;
  const sharesJson = parseSharesTextarea($("quorumShares"));
  if (!sharesJson) {
    showResult(resEl, false, "Paste at least 2 armored shares (one per line) to reconstruct.");
    return;
  }

  await withBusyButton($("btnQuorumReconstruct"), "Reconstructing…", async () => {
    try {
      const resp = JSON.parse(await callWorker("quorumReconstruct", { sharesJson }));
      showResult(
        resEl,
        true,
        `<strong>Reconstructed secret from ${escapeHtml(resp.shares_used)} shares</strong><br/>` +
          `Recovered Secret (hex): <code>${escapeHtml(resp.secret_hex)}</code>`
      );
    } catch (err) {
      showResult(resEl, false, `Reconstruction failed: ${escapeHtml(err.message || err)}`);
    }
  });
});

(async () => {
  try {
    const info = await callWorker("init");
    wasmReady = true;
    $("wasmStatus").classList.add("ready");
    $("wasmStatusText").textContent = `WASM v${info.version} Ready • Web Worker • 100% Client-Side`;
  } catch (err) {
    $("wasmStatus").classList.add("error");
    $("wasmStatusText").textContent = "WASM module not built (run wasm-pack)";
    console.error("Failed to initialize ferroseal-wasm worker:", err);
  }
})();
