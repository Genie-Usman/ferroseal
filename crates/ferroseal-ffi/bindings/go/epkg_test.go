package epkg

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestBufferAndFileRoundtrip(t *testing.T) {
	prov, err := NewPassphraseProvider("go-ffi-passphrase-1234", 1024, 1, 1)
	if err != nil {
		t.Fatalf("NewPassphraseProvider failed: %v", err)
	}
	defer prov.Close()

	// 1. Non-empty AES-256-GCM buffer roundtrip
	msg := []byte("Hello from Go cgo bindings via FerroSeal C-ABI!")
	sealed, err := EncryptBuffer(msg, prov, CipherAes256Gcm, 65536)
	if err != nil {
		t.Fatalf("EncryptBuffer failed: %v", err)
	}
	plain, err := DecryptBuffer(sealed, prov)
	if err != nil {
		t.Fatalf("DecryptBuffer failed: %v", err)
	}
	if !bytes.Equal(plain, msg) {
		t.Fatalf("plaintext mismatch: got %q, want %q", plain, msg)
	}

	// 2. Empty payload roundtrip with ChaCha20-Poly1305
	emptySealed, err := EncryptBuffer([]byte{}, prov, CipherChaCha20Poly1305, 65536)
	if err != nil {
		t.Fatalf("EncryptBuffer(empty) failed: %v", err)
	}
	emptyPlain, err := DecryptBuffer(emptySealed, prov)
	if err != nil {
		t.Fatalf("DecryptBuffer(empty) failed: %v", err)
	}
	if len(emptyPlain) != 0 {
		t.Fatalf("expected empty plaintext, got %d bytes", len(emptyPlain))
	}

	// 3. Invalid cipher suite and nil provider must error safely
	if _, err := EncryptBuffer(msg, nil, CipherAes256Gcm, 0); err == nil {
		t.Fatal("expected error for nil provider")
	}
	if _, err := EncryptBuffer(msg, prov, CipherSuite(99), 0); err == nil {
		t.Fatal("expected error for invalid cipher suite")
	}

	// 4. File encrypt, rotate, and decrypt roundtrip
	tmp := t.TempDir()
	inPath := filepath.Join(tmp, "input.txt")
	encPath := filepath.Join(tmp, "input.epkg")
	rotPath := filepath.Join(tmp, "rotated.epkg")
	outPath := filepath.Join(tmp, "output.txt")

	if err := os.WriteFile(inPath, msg, 0o600); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}
	if err := EncryptFile(inPath, encPath, prov, CipherAes256Gcm, 65536); err != nil {
		t.Fatalf("EncryptFile failed: %v", err)
	}

	prov2, err := NewPassphraseProvider("go-ffi-rotated-5678", 1024, 1, 1)
	if err != nil {
		t.Fatalf("second NewPassphraseProvider failed: %v", err)
	}
	defer prov2.Close()

	if err := RotateFile(encPath, rotPath, prov, prov2); err != nil {
		t.Fatalf("RotateFile failed: %v", err)
	}
	if err := DecryptFile(rotPath, outPath, prov2); err != nil {
		t.Fatalf("DecryptFile failed: %v", err)
	}
	recovered, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}
	if !bytes.Equal(recovered, msg) {
		t.Fatalf("file roundtrip mismatch: got %q, want %q", recovered, msg)
	}
}
