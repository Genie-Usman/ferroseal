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

const $ = (id) => document.getElementById(id);

let wasmReady = false;
let selectedEncFile = null;
let selectedDecFile = null;
let selectedInspFile = null;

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
});

wireDropzone($("decDropzone"), $("decFile"), (file) => {
  selectedDecFile = file;
  $("decFileInfo").textContent = `Selected: ${file.name} (${formatBytes(file.size)})`;
});

wireDropzone($("inspDropzone"), $("inspFile"), async (file) => {
  selectedInspFile = file;
  $("inspFileInfo").textContent = `Selected: ${file.name} (${formatBytes(file.size)})`;
  if (!wasmReady) return;
  try {
    const bytes = new Uint8Array(await file.arrayBuffer());
    const info = JSON.parse(inspect_bytes(bytes));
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
    showResult($("inspHeaderOut"), false, `Header inspection failed: ${escapeHtml(err)}`);
  }
});

$("btnEncrypt").addEventListener("click", async () => {
  const resEl = $("encResult");
  if (!wasmReady) {
    showResult(resEl, false, "WASM engine is still loading.");
    return;
  }

  try {
    let bytes;
    let outName;
    if (selectedEncFile) {
      bytes = new Uint8Array(await selectedEncFile.arrayBuffer());
      outName = `${selectedEncFile.name}.epkg`;
    } else {
      const text = $("encText").value;
      if (!text) {
        showResult(resEl, false, "Select a file or enter plaintext to encrypt.");
        return;
      }
      bytes = new TextEncoder().encode(text);
      outName = "secret.txt.epkg";
    }

    const pass = $("encPass").value || undefined;
    const recipient = $("encRecipient").value.trim() || undefined;
    const cipher = $("encCipher").value;

    const t0 = performance.now();
    const sealed = encrypt_bytes(bytes, pass, recipient, cipher, undefined);
    const ms = (performance.now() - t0).toFixed(1);

    downloadBlob(sealed, outName);
    showResult(
      resEl,
      true,
      `<strong>Encrypted in ${ms} ms (100% locally)</strong><br/>` +
        `Input: <code>${formatBytes(bytes.length)}</code> → Output: <code>${escapeHtml(outName)}</code> (${formatBytes(sealed.length)})`
    );
  } catch (err) {
    showResult(resEl, false, `Encryption failed: ${escapeHtml(err)}`);
  }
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

  try {
    const bytes = new Uint8Array(await selectedDecFile.arrayBuffer());
    const pass = $("decPass").value || undefined;
    const secret = $("decSecret").value.trim() || undefined;

    const t0 = performance.now();
    const plain = decrypt_bytes(bytes, pass, secret);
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
    showResult(resEl, false, `Decryption failed: ${escapeHtml(err)}`);
  }
});

$("btnVerify").addEventListener("click", async () => {
  const resEl = $("verResult");
  if (!wasmReady || !selectedInspFile) {
    showResult(resEl, false, "Select an .epkg file above first.");
    return;
  }

  try {
    const bytes = new Uint8Array(await selectedInspFile.arrayBuffer());
    const pass = $("verPass").value || undefined;
    const secret = $("verSecret").value.trim() || undefined;
    const report = JSON.parse(verify_bytes(bytes, pass, secret));
    showResult(
      resEl,
      true,
      `<strong>Integrity verified (Header-MAC + all AEAD chunk tags valid)</strong><br/>` +
        `Chunks: <code>${escapeHtml(report.total_chunks)}</code> • ` +
        `Ciphertext: <code>${formatBytes(report.ciphertext_bytes)}</code> • ` +
        `Cipher: <code>${escapeHtml(report.cipher_suite)}</code>`
    );
  } catch (err) {
    showResult(resEl, false, `Verification failed: ${escapeHtml(err)}`);
  }
});

$("btnGenPq").addEventListener("click", () => {
  try {
    const kp = JSON.parse(generate_pq_keypair());
    $("keyPub").value = kp.public_key;
    $("keySec").value = kp.secret_key;
    showResult(
      $("keyResult"),
      true,
      "Generated Hybrid Post-Quantum (<code>X25519 + ML-KEM-768</code>) keypair locally in memory."
    );
  } catch (err) {
    showResult($("keyResult"), false, `Key generation failed: ${escapeHtml(err)}`);
  }
});

$("btnGenX25519").addEventListener("click", () => {
  try {
    const kp = JSON.parse(generate_x25519_keypair());
    $("keyPub").value = kp.public_key;
    $("keySec").value = kp.secret_key;
    showResult($("keyResult"), true, "Generated classical <code>X25519</code> keypair locally in memory.");
  } catch (err) {
    showResult($("keyResult"), false, `Key generation failed: ${escapeHtml(err)}`);
  }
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

$("btnQuorumSplit").addEventListener("click", () => {
  try {
    const m = parseInt($("quorumM").value, 10);
    const n = parseInt($("quorumN").value, 10);
    const secret = $("quorumSecret").value.trim() || undefined;
    const resp = JSON.parse(quorum_split(m, n, secret));
    $("quorumShares").value = resp.shares.join("\n");
    showResult(
      $("quorumResult"),
      true,
      `<strong>Split secret into ${escapeHtml(resp.threshold_m)}-of-${escapeHtml(resp.total_shares_n)} shares</strong><br/>` +
        `Master Secret (hex): <code>${escapeHtml(resp.secret_hex)}</code>`
    );
  } catch (err) {
    showResult($("quorumResult"), false, `Quorum split failed: ${escapeHtml(err)}`);
  }
});

$("btnQuorumReconstruct").addEventListener("click", () => {
  try {
    const shares = $("quorumShares")
      .value.split(/\r?\n/)
      .map((s) => s.trim())
      .filter((s) => s.length > 0 && !s.startsWith("#"));
    const resp = JSON.parse(quorum_reconstruct(JSON.stringify(shares)));
    showResult(
      $("quorumResult"),
      true,
      `<strong>Reconstructed secret from ${escapeHtml(resp.shares_used)} shares</strong><br/>` +
        `Recovered Secret (hex): <code>${escapeHtml(resp.secret_hex)}</code>`
    );
  } catch (err) {
    showResult($("quorumResult"), false, `Reconstruction failed: ${escapeHtml(err)}`);
  }
});

(async () => {
  try {
    await init();
    wasmReady = true;
    $("wasmStatus").classList.add("ready");
    $("wasmStatusText").textContent = `WASM v${version()} Ready • 100% Client-Side`;
  } catch (err) {
    $("wasmStatus").classList.add("error");
    $("wasmStatusText").textContent = "WASM module not built (run wasm-pack)";
    console.error("Failed to initialize ferroseal-wasm:", err);
  }
})();
