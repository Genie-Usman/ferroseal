// Package epkg provides Go bindings for the FerroSeal (.epkg) post-quantum streaming encryption engine.
package epkg

/*
#cgo CFLAGS: -I../../include
#cgo LDFLAGS: -lferroseal_ffi
#include "epkg.h"
#include <stdlib.h>
*/
import "C"
import (
	"errors"
	"math"
	"runtime"
	"unsafe"
)

// CipherSuite represents symmetric encryption algorithms.
type CipherSuite int

const (
	CipherAes256Gcm       CipherSuite = 1
	CipherChaCha20Poly1305 CipherSuite = 2
)

// KeyProvider wraps the native C-ABI EpkgKeyProvider handle.
type KeyProvider struct {
	handle *C.EpkgKeyProvider
}

// Close deterministically releases the underlying native KeyProvider handle.
func (p *KeyProvider) Close() {
	if p != nil && p.handle != nil {
		C.epkg_provider_free(p.handle)
		p.handle = nil
		runtime.SetFinalizer(p, nil)
	}
}

// NewPassphraseProvider creates a KeyProvider from an Argon2id passphrase.
func NewPassphraseProvider(passphrase string, memoryKib, iterations, parallelism uint32) (*KeyProvider, error) {
	// Pin goroutine to a single OS thread across the C call and thread-local `epkg_last_error_message`.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	cPass := C.CString(passphrase)
	passLen := C.size_t(len(passphrase))
	defer func() {
		if passLen > 0 {
			C.epkg_zeroize_buffer((*C.uint8_t)(unsafe.Pointer(cPass)), passLen)
		}
		C.free(unsafe.Pointer(cPass))
	}()

	var handle *C.EpkgKeyProvider
	code := C.epkg_passphrase_provider_create(
		cPass,
		nil,
		nil,
		C.uint32_t(memoryKib),
		C.uint32_t(iterations),
		C.uint32_t(parallelism),
		&handle,
	)

	if code != C.EPKG_OK {
		return nil, getLastError()
	}

	p := &KeyProvider{handle: handle}
	runtime.SetFinalizer(p, func(obj *KeyProvider) {
		obj.Close()
	})
	return p, nil
}

// EncryptBuffer encrypts in-memory data to .epkg container format.
func EncryptBuffer(data []byte, provider *KeyProvider, cipher CipherSuite, chunkSize uint32) ([]byte, error) {
	if provider == nil || provider.handle == nil {
		return nil, errors.New("nil or closed KeyProvider")
	}
	if cipher != CipherAes256Gcm && cipher != CipherChaCha20Poly1305 {
		return nil, errors.New("invalid cipher suite")
	}

	// Pin goroutine to one OS thread so `getLastError()` reads the exact thread-local error.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	var inPtr *C.uint8_t
	var emptyByte byte
	if len(data) > 0 {
		inPtr = (*C.uint8_t)(unsafe.Pointer(&data[0]))
	} else {
		inPtr = (*C.uint8_t)(unsafe.Pointer(&emptyByte))
	}

	var outPtr *C.uint8_t
	var outLen C.size_t

	code := C.epkg_encrypt_buffer(
		inPtr,
		C.size_t(len(data)),
		provider.handle,
		C.EpkgCipherSuite(cipher),
		C.uint32_t(chunkSize),
		&outPtr,
		&outLen,
	)
	runtime.KeepAlive(provider)

	if code != C.EPKG_OK {
		return nil, getLastError()
	}
	defer C.epkg_free_buffer(outPtr, outLen)
	if uint64(outLen) > math.MaxInt32 {
		return nil, errors.New("encrypted buffer exceeds GoBytes C.int limit")
	}

	return C.GoBytes(unsafe.Pointer(outPtr), C.int(outLen)), nil
}

// DecryptBuffer decrypts in-memory .epkg container data.
func DecryptBuffer(containerData []byte, provider *KeyProvider) ([]byte, error) {
	if provider == nil || provider.handle == nil {
		return nil, errors.New("nil or closed KeyProvider")
	}
	if len(containerData) == 0 {
		return nil, errors.New("empty container buffer")
	}

	// Pin goroutine to one OS thread so `getLastError()` reads the exact thread-local error.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	var outPtr *C.uint8_t
	var outLen C.size_t

	code := C.epkg_decrypt_buffer(
		(*C.uint8_t)(unsafe.Pointer(&containerData[0])),
		C.size_t(len(containerData)),
		provider.handle,
		&outPtr,
		&outLen,
	)
	runtime.KeepAlive(provider)

	if code != C.EPKG_OK {
		return nil, getLastError()
	}
	defer func() {
		if outPtr != nil && outLen > 0 {
			C.epkg_zeroize_buffer(outPtr, outLen)
		}
		C.epkg_free_buffer(outPtr, outLen)
	}()
	if uint64(outLen) > math.MaxInt32 {
		return nil, errors.New("decrypted buffer exceeds GoBytes C.int limit")
	}
	if outLen == 0 {
		return []byte{}, nil
	}

	return C.GoBytes(unsafe.Pointer(outPtr), C.int(outLen)), nil
}

// GenerateKeyfileProvider creates a new 256-bit keyfile on disk and returns a KeyProvider.
func GenerateKeyfileProvider(path string) (*KeyProvider, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	cPath := C.CString(path)
	defer C.free(unsafe.Pointer(cPath))

	var handle *C.EpkgKeyProvider
	if code := C.epkg_keyfile_provider_generate(cPath, &handle); code != C.EPKG_OK {
		return nil, getLastError()
	}

	p := &KeyProvider{handle: handle}
	runtime.SetFinalizer(p, func(obj *KeyProvider) { obj.Close() })
	return p, nil
}

// LoadKeyfileProvider loads an existing 256-bit keyfile from disk and returns a KeyProvider.
func LoadKeyfileProvider(path string) (*KeyProvider, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	cPath := C.CString(path)
	defer C.free(unsafe.Pointer(cPath))

	var handle *C.EpkgKeyProvider
	if code := C.epkg_keyfile_provider_load(cPath, &handle); code != C.EPKG_OK {
		return nil, getLastError()
	}

	p := &KeyProvider{handle: handle}
	runtime.SetFinalizer(p, func(obj *KeyProvider) { obj.Close() })
	return p, nil
}

// EncryptFile encrypts inputPath to a .epkg container at outputPath.
func EncryptFile(inputPath, outputPath string, provider *KeyProvider, cipher CipherSuite, chunkSize uint32) error {
	if provider == nil || provider.handle == nil {
		return errors.New("nil or closed KeyProvider")
	}
	if cipher != CipherAes256Gcm && cipher != CipherChaCha20Poly1305 {
		return errors.New("invalid cipher suite")
	}

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	cIn := C.CString(inputPath)
	cOut := C.CString(outputPath)
	defer C.free(unsafe.Pointer(cIn))
	defer C.free(unsafe.Pointer(cOut))

	code := C.epkg_encrypt_file(cIn, cOut, provider.handle, C.EpkgCipherSuite(cipher), C.uint32_t(chunkSize))
	runtime.KeepAlive(provider)
	if code != C.EPKG_OK {
		return getLastError()
	}
	return nil
}

// DecryptFile decrypts a .epkg container at inputPath to outputPath.
func DecryptFile(inputPath, outputPath string, provider *KeyProvider) error {
	if provider == nil || provider.handle == nil {
		return errors.New("nil or closed KeyProvider")
	}

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	cIn := C.CString(inputPath)
	cOut := C.CString(outputPath)
	defer C.free(unsafe.Pointer(cIn))
	defer C.free(unsafe.Pointer(cOut))

	code := C.epkg_decrypt_file(cIn, cOut, provider.handle)
	runtime.KeepAlive(provider)
	if code != C.EPKG_OK {
		return getLastError()
	}
	return nil
}

// RotateFile performs O(1) header-only KEK rotation from oldProvider to newProvider.
func RotateFile(inputPath, outputPath string, oldProvider, newProvider *KeyProvider) error {
	if oldProvider == nil || oldProvider.handle == nil || newProvider == nil || newProvider.handle == nil {
		return errors.New("nil or closed KeyProvider")
	}

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	cIn := C.CString(inputPath)
	cOut := C.CString(outputPath)
	defer C.free(unsafe.Pointer(cIn))
	defer C.free(unsafe.Pointer(cOut))

	code := C.epkg_rotate_file(cIn, cOut, oldProvider.handle, newProvider.handle)
	runtime.KeepAlive(oldProvider)
	runtime.KeepAlive(newProvider)
	if code != C.EPKG_OK {
		return getLastError()
	}
	return nil
}

func getLastError() error {
	buf := make([]byte, 1024)
	n := C.epkg_last_error_message((*C.char)(unsafe.Pointer(&buf[0])), C.size_t(len(buf)))
	if n > 0 {
		return errors.New(string(buf[:n]))
	}
	return errors.New("unknown epkg error")
}
