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

// NewPassphraseProvider creates a KeyProvider from an Argon2id passphrase.
func NewPassphraseProvider(passphrase string, memoryKib, iterations, parallelism uint32) (*KeyProvider, error) {
	cPass := C.CString(passphrase)
	defer C.free(unsafe.Pointer(cPass))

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
		if obj.handle != nil {
			C.epkg_provider_free(obj.handle)
			obj.handle = nil
		}
	})
	return p, nil
}

// EncryptBuffer encrypts in-memory data to .epkg container format.
func EncryptBuffer(data []byte, provider *KeyProvider, cipher CipherSuite, chunkSize uint32) ([]byte, error) {
	if len(data) == 0 {
		return nil, errors.New("empty data buffer")
	}

	var outPtr *C.uint8_t
	var outLen C.size_t

	code := C.epkg_encrypt_buffer(
		(*C.uint8_t)(unsafe.Pointer(&data[0])),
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
	if len(containerData) == 0 {
		return nil, errors.New("empty container buffer")
	}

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
	defer C.epkg_free_buffer(outPtr, outLen)
	if uint64(outLen) > math.MaxInt32 {
		return nil, errors.New("decrypted buffer exceeds GoBytes C.int limit")
	}

	return C.GoBytes(unsafe.Pointer(outPtr), C.int(outLen)), nil
}

func getLastError() error {
	buf := make([]byte, 1024)
	n := C.epkg_last_error_message((*C.char)(unsafe.Pointer(&buf[0])), C.size_t(len(buf)))
	if n > 0 {
		return errors.New(string(buf[:n]))
	}
	return errors.New("unknown epkg error")
}
