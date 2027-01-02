(function () {
  "use strict";

  const tauri = window.__TAURI__;
  const invoke = tauri?.core?.invoke;
  const listen = tauri?.event?.listen;

  const elements = {
    dropOverlay: document.getElementById('dropOverlay'),
    hwText: document.getElementById('hwText'),
    encInput: document.getElementById('encInput'),
    encOutput: document.getElementById('encOutput'),
    encFileMeta: document.getElementById('encFileMeta'),
    encPassphrase: document.getElementById('encPassphrase'),
    encPassConfirm: document.getElementById('encPassConfirm'),
    encRecipients: document.getElementById('encRecipients'),
    encCipher: document.getElementById('encCipher'),
    encCompress: document.getElementById('encCompress'),
    encMode: document.getElementById('encMode'),
    btnEncBrowse: document.getElementById('btnEncBrowse'),
    btnEncSave: document.getElementById('btnEncSave'),
    btnEncrypt: document.getElementById('btnEncrypt'),
    btnEncCancel: document.getElementById('btnEncCancel'),
    encProgressWrap: document.getElementById('encProgressWrap'),
    encProgressFill: document.getElementById('encProgressFill'),
    encProgressLabel: document.getElementById('encProgressLabel'),
    encProgressStats: document.getElementById('encProgressStats'),
    encResult: document.getElementById('encResult'),
    decInput: document.getElementById('decInput'),
    decOutput: document.getElementById('decOutput'),
    decPassphrase: document.getElementById('decPassphrase'),
    decSecretKey: document.getElementById('decSecretKey'),
    btnDecBrowse: document.getElementById('btnDecBrowse'),
    btnDecSave: document.getElementById('btnDecSave'),
    btnDecrypt: document.getElementById('btnDecrypt'),
    btnDecCancel: document.getElementById('btnDecCancel'),
    decProgressWrap: document.getElementById('decProgressWrap'),
    decProgressFill: document.getElementById('decProgressFill'),
    decProgressLabel: document.getElementById('decProgressLabel'),
    decProgressStats: document.getElementById('decProgressStats'),
    decResult: document.getElementById('decResult'),
    verInput: document.getElementById('verInput'),
    verPassphrase: document.getElementById('verPassphrase'),
    verSecretKey: document.getElementById('verSecretKey'),
    btnVerBrowse: document.getElementById('btnVerBrowse'),
    btnVerify: document.getElementById('btnVerify'),
    verResult: document.getElementById('verResult'),
    rotInput: document.getElementById('rotInput'),
    rotOutput: document.getElementById('rotOutput'),
    rotOldPass: document.getElementById('rotOldPass'),
    rotNewPass: document.getElementById('rotNewPass'),
    rotNewPassConfirm: document.getElementById('rotNewPassConfirm'),
    btnRotBrowse: document.getElementById('btnRotBrowse'),
    btnRotSave: document.getElementById('btnRotSave'),
    btnRotate: document.getElementById('btnRotate'),
    rotResult: document.getElementById('rotResult'),
    inspInput: document.getElementById('inspInput'),
    btnInspBrowse: document.getElementById('btnInspBrowse'),
    btnInspect: document.getElementById('btnInspect'),
    inspectOutput: document.getElementById('inspectOutput'),
    quorumM: document.getElementById('quorumM'),
    quorumN: document.getElementById('quorumN'),
    quorumSecretIn: document.getElementById('quorumSecretIn'),
    quorumSharesOut: document.getElementById('quorumSharesOut'),
    btnQuorumSplit: document.getElementById('btnQuorumSplit'),
    btnQuorumReconstruct: document.getElementById('btnQuorumReconstruct'),
    quorumResult: document.getElementById('quorumResult'),
    btnGenPqKeys: document.getElementById('btnGenPqKeys'),
    btnGenKeys: document.getElementById('btnGenKeys'),
    keyPublic: document.getElementById('keyPublic'),
    keySecret: document.getElementById('keySecret'),
    btnCopyPub: document.getElementById('btnCopyPub'),
    btnCopySec: document.getElementById('btnCopySec'),
    keyResult: document.getElementById('keyResult'),
  };

  let activeEncJobId = null;
  let activeDecJobId = null;
  let lastDropKey = "";
  let lastDropAt = 0;

  function formatBytes(bytes) {
    if (!Number.isFinite(bytes) || bytes === 0) return "0 B";
    const units = ["B", "KB", "MB", "GB", "TB"];
    const i = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
    return `${(bytes / Math.pow(1024, i)).toFixed(i === 0 ? 0 : 2)} ${units[i]}`;
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function switchTab(name) {
    document.querySelectorAll(".tab").forEach((t) => {
      t.classList.toggle("active", t.dataset.tab === name);
    });
    document.querySelectorAll(".panel").forEach((p) => {
      p.classList.toggle("active", p.id === `panel-${name}`);
    });
  }

  document.querySelectorAll(".tab").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  async function initHardwareBadge() {
    if (!invoke) return;
    try {
      const hw = await invoke("get_hardware_info");
      const caps = [];
      if (hw.aes_ni) caps.push("AES-NI");
      if (hw.avx2) caps.push("AVX2");
      if (hw.neon) caps.push("NEON");
      const capStr = caps.length ? caps.join(" + ") : "Portable SIMD";
      elements.hwText.textContent = `Offline • ${capStr} • ${hw.cpu_cores} cores`;
    } catch {
      elements.hwText.textContent = "Offline • Local Execution";
    }
  }

  async function loadInputFile(path, autoSwitch) {
    if (!path || !invoke) return;
    if (autoSwitch && path.toLowerCase().endsWith(".epkg")) {
      elements.decInput.value = path;
      elements.decOutput.value = "";
      elements.verInput.value = path;
      elements.rotInput.value = path;
      elements.rotOutput.value = "";
      elements.inspInput.value = path;
      switchTab("decrypt");
      return;
    }
    elements.encInput.value = path;
    elements.encOutput.value = "";
    if (autoSwitch) switchTab("encrypt");
    try {
      const info = await invoke("get_file_info", { path });
      elements.encFileMeta.textContent = `${info.name} (${formatBytes(info.size_bytes)})`;
    } catch {
      elements.encFileMeta.textContent = "";
    }
  }

  function handleDroppedPaths(paths) {
    elements.dropOverlay.classList.add("hidden");
    if (!Array.isArray(paths) || paths.length === 0) return;
    const first = paths[0];
    const now = Date.now();
    // Deduplicate duplicate platform drag-drop emissions within a 250ms window
    if (first === lastDropKey && now - lastDropAt < 250) return;
    lastDropKey = first;
    lastDropAt = now;
    loadInputFile(first, true);
  }

  async function initDragDropAndEvents() {
    let nativeDragWired = false;
    const getCurrentWebview = tauri?.webview?.getCurrentWebview;
    if (typeof getCurrentWebview === "function") {
      try {
        const webview = getCurrentWebview();
        if (webview && typeof webview.onDragDropEvent === "function") {
          await webview.onDragDropEvent((event) => {
            const payload = event.payload;
            if (payload.type === "enter" || payload.type === "over") {
              elements.dropOverlay.classList.remove("hidden");
            } else if (payload.type === "leave") {
              elements.dropOverlay.classList.add("hidden");
            } else if (payload.type === "drop") {
              handleDroppedPaths(payload.paths);
            }
          });
          nativeDragWired = true;
        }
      } catch {
        // Fallback event listeners registered below
      }
    }

    if (typeof listen === "function") {
      if (!nativeDragWired) {
        listen("tauri://drag-enter", () => elements.dropOverlay.classList.remove("hidden"));
        listen("tauri://drag-leave", () => elements.dropOverlay.classList.add("hidden"));
        listen("tauri://drag-drop", (event) => handleDroppedPaths(event.payload?.paths || event.payload));
        listen("file-drag-enter", () => elements.dropOverlay.classList.remove("hidden"));
        listen("file-drag-leave", () => elements.dropOverlay.classList.add("hidden"));
        listen("file-drop", (event) => handleDroppedPaths(event.payload));
      }

      listen("progress-event", (event) => {
        const p = event.payload;
        if (p.job_id === activeEncJobId) {
          elements.encProgressFill.style.width = `${Math.min(100, p.percent).toFixed(1)}%`;
          elements.encProgressLabel.textContent = `${p.status} (${formatBytes(p.bytes_processed)} / ${formatBytes(p.total_bytes)})`;
          elements.encProgressStats.textContent = `${p.percent.toFixed(1)}% • ${p.speed_mbps.toFixed(1)} MB/s`;
        } else if (p.job_id === activeDecJobId) {
          elements.decProgressFill.style.width = `${Math.min(100, p.percent).toFixed(1)}%`;
          elements.decProgressLabel.textContent = `${p.status} (${formatBytes(p.bytes_processed)} / ${formatBytes(p.total_bytes)})`;
          elements.decProgressStats.textContent = `${p.percent.toFixed(1)}% • ${p.speed_mbps.toFixed(1)} MB/s`;
        }
      });
    }
  }

  elements.btnEncBrowse.addEventListener("click", async () => {
    const path = await invoke("select_file", { title: "Select File to Encrypt" });
    if (path) loadInputFile(path, false);
  });

  elements.btnEncSave.addEventListener("click", async () => {
    const isSfx = elements.encMode.value === "sfx" || elements.encMode.value === "sfx-gui";
    const defName = isSfx ? "protected.exe" : "archive.epkg";
    const path = await invoke("select_save_file", { title: "Save Encrypted Output", defaultName: defName });
    if (path) elements.encOutput.value = path;
  });

  elements.btnDecBrowse.addEventListener("click", async () => {
    const path = await invoke("select_file", { title: "Select .epkg Container" });
    if (path) {
      elements.decInput.value = path;
      elements.decOutput.value = "";
    }
  });

  elements.btnDecSave.addEventListener("click", async () => {
    const path = await invoke("select_save_file", { title: "Save Decrypted File", defaultName: "decrypted.bin" });
    if (path) elements.decOutput.value = path;
  });

  elements.btnInspBrowse.addEventListener("click", async () => {
    const path = await invoke("select_file", { title: "Select .epkg Container to Inspect" });
    if (path) {
      elements.inspInput.value = path;
      runInspect();
    }
  });

  elements.btnVerBrowse.addEventListener("click", async () => {
    const path = await invoke("select_file", { title: "Select .epkg Container to Verify" });
    if (path) elements.verInput.value = path;
  });

  elements.btnRotBrowse.addEventListener("click", async () => {
    const path = await invoke("select_file", { title: "Select .epkg Container to Rotate" });
    if (path) {
      elements.rotInput.value = path;
      elements.rotOutput.value = "";
    }
  });

  elements.btnRotSave.addEventListener("click", async () => {
    const path = await invoke("select_save_file", { title: "Save Rotated Container", defaultName: "rotated.epkg" });
    if (path) elements.rotOutput.value = path;
  });

  function showResult(el, ok, html, revealPath) {
    el.className = `result-box ${ok ? "ok" : "err"}`;
    el.innerHTML = html;
    if (ok && revealPath) {
      const wrap = document.createElement("div");
      wrap.className = "result-actions";
      const btn = document.createElement("button");
      btn.className = "btn secondary";
      btn.type = "button";
      btn.textContent = "Show in Folder";
      btn.addEventListener("click", () => invoke("open_in_folder", { path: revealPath }));
      wrap.appendChild(btn);
      el.appendChild(wrap);
    }
    el.classList.remove("hidden");
  }

  elements.btnEncrypt.addEventListener("click", async () => {
    const inputPath = elements.encInput.value.trim();
    const outputPath = elements.encOutput.value.trim() || null;
    const pass = elements.encPassphrase.value;
    const confirm = elements.encPassConfirm.value;
    const recipientsRaw = elements.encRecipients.value.trim();
    const recipients = recipientsRaw
      ? recipientsRaw.split(",").map((s) => s.trim()).filter(Boolean)
      : [];

    const resEl = elements.encResult;
    resEl.classList.add("hidden");

    if (!inputPath) {
      showResult(resEl, false, "Please select an input file.");
      return;
    }
    if (!pass && recipients.length === 0) {
      showResult(resEl, false, "Provide a passphrase or at least one recipient public key.");
      return;
    }
    if (pass && pass !== confirm) {
      showResult(resEl, false, "Passphrases do not match.");
      return;
    }

    const jobId = `enc-${Date.now()}`;
    activeEncJobId = jobId;
    elements.btnEncrypt.disabled = true;
    elements.btnEncCancel.classList.remove("hidden");
    elements.encProgressWrap.classList.remove("hidden");
    elements.encProgressFill.style.width = "0%";

    try {
      const isSfx = elements.encMode.value === "sfx" || elements.encMode.value === "sfx-gui";
      const sfxGui = elements.encMode.value === "sfx-gui";
      const summary = await invoke("encrypt_file", {
        jobId,
        request: {
          input_path: inputPath,
          output_path: outputPath,
          passphrase: pass || null,
          key_file_path: null,
          recipients,
          cipher: elements.encCipher.value,
          compress: elements.encCompress.value,
          compress_level: 3,
          chunk_size: 65536,
          kdf_memory_kib: 65536,
          kdf_iterations: 3,
          kdf_parallelism: 4,
          threads: null,
          is_sfx: isSfx,
          sfx_gui: sfxGui,
        },
      });
      elements.encProgressFill.style.width = "100%";
      showResult(
        resEl,
        true,
        `<strong>Encrypted successfully</strong><br/>` +
          `Output: <code>${escapeHtml(summary.output_path)}</code><br/>` +
          `Cipher: <code>${escapeHtml(summary.cipher_suite)}</code> • ` +
          `Compression: <code>${escapeHtml(summary.compression)}</code> • ` +
          `Processed: <code>${formatBytes(summary.bytes_encrypted)}</code>`,
        summary.output_path
      );
    } catch (err) {
      elements.encProgressWrap.classList.add("hidden");
      elements.encProgressFill.style.width = "0%";
      showResult(resEl, false, `Encryption failed: ${escapeHtml(err)}`);
    } finally {
      activeEncJobId = null;
      elements.btnEncrypt.disabled = false;
      elements.btnEncCancel.classList.add("hidden");
    }
  });

  elements.btnEncCancel.addEventListener("click", () => {
    if (activeEncJobId) invoke("cancel_job", { jobId: activeEncJobId });
  });

  elements.btnDecrypt.addEventListener("click", async () => {
    const inputPath = elements.decInput.value.trim();
    const outputPath = elements.decOutput.value.trim() || null;
    const pass = elements.decPassphrase.value;
    const secretKey = elements.decSecretKey.value.trim();
    const resEl = elements.decResult;
    resEl.classList.add("hidden");

    if (!inputPath) {
      showResult(resEl, false, "Please select an .epkg container.");
      return;
    }
    if (!pass && !secretKey) {
      showResult(resEl, false, "Provide either a passphrase or a recipient secret key (X25519 or ML-KEM-768).");
      return;
    }

    const jobId = `dec-${Date.now()}`;
    activeDecJobId = jobId;
    elements.btnDecrypt.disabled = true;
    elements.btnDecCancel.classList.remove("hidden");
    elements.decProgressWrap.classList.remove("hidden");
    elements.decProgressFill.style.width = "0%";

    try {
      const summary = await invoke("decrypt_file", {
        jobId,
        request: {
          input_path: inputPath,
          output_path: outputPath,
          passphrase: pass || null,
          key_file_path: null,
          secret_key: secretKey || null,
        },
      });
      elements.decProgressFill.style.width = "100%";
      showResult(
        resEl,
        true,
        `<strong>Authenticated &amp; decrypted successfully</strong><br/>` +
          `Output: <code>${escapeHtml(summary.output_path)}</code><br/>` +
          `Cipher: <code>${escapeHtml(summary.cipher_suite)}</code> • ` +
          `Size: <code>${formatBytes(summary.bytes_decrypted)}</code>`,
        summary.output_path
      );
    } catch (err) {
      elements.decProgressWrap.classList.add("hidden");
      elements.decProgressFill.style.width = "0%";
      showResult(resEl, false, `Decryption failed: ${escapeHtml(err)}`);
    } finally {
      activeDecJobId = null;
      elements.btnDecrypt.disabled = false;
      elements.btnDecCancel.classList.add("hidden");
    }
  });

  elements.btnDecCancel.addEventListener("click", () => {
    if (activeDecJobId) invoke("cancel_job", { jobId: activeDecJobId });
  });

  async function runInspect() {
    const path = elements.inspInput.value.trim();
    const out = elements.inspectOutput;
    if (!path) return;
    try {
      const info = await invoke("inspect_container", { path });
      const slots = (info.recipient_slots || [])
        .map((s) => `${s.slot_type} (${s.recipient_id || s.slot_id})`)
        .join(", ") || "Legacy Passphrase Slot";
      const quorum = info.quorum_slot
        ? `${info.quorum_slot.threshold_m}-of-${info.quorum_slot.total_shares_n}`
        : "None";

      out.innerHTML = `
        <div class="kv-grid">
          <div class="kv-key">File ID</div><div class="kv-val">${escapeHtml(info.file_id)}</div>
          <div class="kv-key">Format Version</div><div class="kv-val">v${escapeHtml(info.version)}</div>
          <div class="kv-key">File Size</div><div class="kv-val">${formatBytes(info.file_size)}</div>
          <div class="kv-key">Cipher Suite</div><div class="kv-val">${escapeHtml(info.cipher_suite)}</div>
          <div class="kv-key">Compression</div><div class="kv-val">${escapeHtml(info.compression_algorithm)} (level ${escapeHtml(info.compression_level)})</div>
          <div class="kv-key">Chunk Size</div><div class="kv-val">${formatBytes(info.chunk_size)}</div>
          <div class="kv-key">Argon2id KDF</div><div class="kv-val">${escapeHtml(info.kdf_memory_kib)} KiB, t=${escapeHtml(info.kdf_iterations)}, p=${escapeHtml(info.kdf_parallelism)}</div>
          <div class="kv-key">Recipient Slots</div><div class="kv-val">${escapeHtml(slots)}</div>
          <div class="kv-key">Quorum Recovery</div><div class="kv-val">${escapeHtml(quorum)}</div>
        </div>`;
      out.classList.remove("hidden");
    } catch (err) {
      out.innerHTML = `<div class="inspect-err">Inspection failed: ${escapeHtml(err)}</div>`;
      out.classList.remove("hidden");
    }
  }
  elements.btnInspect.addEventListener("click", runInspect);

  elements.btnVerify.addEventListener("click", async () => {
    const inputPath = elements.verInput.value.trim();
    const pass = elements.verPassphrase.value;
    const secretKey = elements.verSecretKey.value.trim();
    const resEl = elements.verResult;
    resEl.classList.add("hidden");

    if (!inputPath) {
      showResult(resEl, false, "Please select an .epkg container to verify.");
      return;
    }
    if (!pass && !secretKey) {
      showResult(resEl, false, "Provide either a passphrase or a recipient secret key.");
      return;
    }

    elements.btnVerify.disabled = true;
    try {
      const summary = await invoke("verify_container", {
        request: {
          input_path: inputPath,
          passphrase: pass || null,
          secret_key: secretKey || null,
          shares: [],
        },
      });
      showResult(
        resEl,
        true,
        `<strong>Integrity verified (zero plaintext written to disk)</strong><br/>` +
          `Version: <code>v${escapeHtml(summary.container_version)}</code> • ` +
          `Chunks: <code>${escapeHtml(summary.total_chunks)}</code> • ` +
          `Ciphertext: <code>${formatBytes(summary.ciphertext_bytes)}</code><br/>` +
          `Cipher: <code>${escapeHtml(summary.cipher_suite)}</code> • ` +
          `Compression: <code>${escapeHtml(summary.compression)}</code>`
      );
    } catch (err) {
      showResult(resEl, false, `Verification failed: ${escapeHtml(err)}`);
    } finally {
      elements.btnVerify.disabled = false;
    }
  });

  elements.btnRotate.addEventListener("click", async () => {
    const inputPath = elements.rotInput.value.trim();
    const outputPath = elements.rotOutput.value.trim() || null;
    const oldPass = elements.rotOldPass.value;
    const newPass = elements.rotNewPass.value;
    const newPassConfirm = elements.rotNewPassConfirm.value;
    const resEl = elements.rotResult;
    resEl.classList.add("hidden");

    if (!inputPath) {
      showResult(resEl, false, "Please select an .epkg container to rotate.");
      return;
    }
    if (!oldPass || !newPass) {
      showResult(resEl, false, "Enter both the current passphrase and the new passphrase.");
      return;
    }
    if (newPass !== newPassConfirm) {
      showResult(resEl, false, "New passphrase confirmation does not match.");
      return;
    }

    elements.btnRotate.disabled = true;
    try {
      const summary = await invoke("rotate_container", {
        request: {
          input_path: inputPath,
          output_path: outputPath,
          old_passphrase: oldPass,
          new_passphrase: newPass,
        },
      });
      showResult(
        resEl,
        true,
        `<strong>Header-only key rotation succeeded</strong><br/>` +
          `Output: <code>${escapeHtml(summary.output_path)}</code><br/>` +
          `Payload stream preserved untouched: <code>${formatBytes(summary.chunk_bytes_copied)}</code>`,
        summary.output_path
      );
    } catch (err) {
      showResult(resEl, false, `Key rotation failed: ${escapeHtml(err)}`);
    } finally {
      elements.btnRotate.disabled = false;
    }
  });

  elements.btnQuorumSplit.addEventListener("click", async () => {
    const m = parseInt(elements.quorumM.value, 10);
    const n = parseInt(elements.quorumN.value, 10);
    const secretHex = elements.quorumSecretIn.value.trim() || null;
    const resEl = elements.quorumResult;
    resEl.classList.add("hidden");

    try {
      const resp = await invoke("quorum_split", {
        request: {
          threshold_m: m,
          total_shares_n: n,
          secret_hex: secretHex,
        },
      });
      elements.quorumSharesOut.value = resp.shares.join("\n");
      showResult(
        resEl,
        true,
        `<strong>Split secret into ${escapeHtml(resp.threshold_m)}-of-${escapeHtml(resp.total_shares_n)} shares</strong><br/>` +
          `Master Secret (hex): <code>${escapeHtml(resp.secret_hex)}</code>`
      );
    } catch (err) {
      showResult(resEl, false, `Quorum split failed: ${escapeHtml(err)}`);
    }
  });

  elements.btnQuorumReconstruct.addEventListener("click", async () => {
    const shares = elements.quorumSharesOut.value
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter((s) => s.length > 0 && !s.startsWith("#"));
    const resEl = elements.quorumResult;
    resEl.classList.add("hidden");

    if (shares.length < 2) {
      showResult(resEl, false, "Paste at least 2 armored shares (one per line) to reconstruct.");
      return;
    }

    try {
      const resp = await invoke("quorum_reconstruct", {
        request: { shares },
      });
      showResult(
        resEl,
        true,
        `<strong>Secret reconstructed from ${escapeHtml(resp.shares_used)} shares</strong><br/>` +
          `Recovered Secret (hex): <code>${escapeHtml(resp.secret_hex)}</code>`
      );
    } catch (err) {
      showResult(resEl, false, `Reconstruction failed: ${escapeHtml(err)}`);
    }
  });

  elements.btnGenPqKeys.addEventListener("click", async () => {
    const resEl = elements.keyResult;
    try {
      const kp = await invoke("generate_pq_keypair");
      elements.keyPublic.value = kp.public_key;
      elements.keySecret.value = kp.secret_key;
      showResult(
        resEl,
        true,
        "Generated fresh Hybrid Post-Quantum (X25519 + ML-KEM-768) keypair in memory. Store the secret key securely."
      );
    } catch (err) {
      showResult(resEl, false, `Post-quantum key generation failed: ${escapeHtml(err)}`);
    }
  });

  elements.btnGenKeys.addEventListener("click", async () => {
    const resEl = elements.keyResult;
    try {
      const kp = await invoke("generate_keypair");
      elements.keyPublic.value = kp.public_key;
      elements.keySecret.value = kp.secret_key;
      showResult(resEl, true, "Generated fresh X25519 keypair in memory. Store the secret key securely.");
    } catch (err) {
      showResult(resEl, false, `Key generation failed: ${escapeHtml(err)}`);
    }
  });

  elements.btnCopyPub.addEventListener("click", async () => {
    const val = elements.keyPublic.value;
    if (val) await navigator.clipboard.writeText(val);
  });

  elements.btnCopySec.addEventListener("click", async () => {
    const val = elements.keySecret.value;
    if (val) await navigator.clipboard.writeText(val);
  });

  initHardwareBadge();
  initDragDropAndEvents();
})();
