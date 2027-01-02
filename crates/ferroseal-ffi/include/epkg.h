/**
 * @file epkg.h
 * @brief FerroSeal (.epkg) Post-Quantum Streaming Encryption Engine C-ABI Header
 * @version 0.2.2
 */

#ifndef EPKG_H
#define EPKG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Return codes for all C-ABI export functions.
 */
typedef enum EpkgErrorCode {
    EPKG_OK = 0,
    EPKG_ERR_NULL_POINTER = -1,
    EPKG_ERR_AUTH_FAILURE = -2,
    EPKG_ERR_INVALID_PARAM = -3,
    EPKG_ERR_IO = -4,
    EPKG_ERR_CRYPTO = -5,
    EPKG_ERR_BUFFER_TOO_SMALL = -6
} EpkgErrorCode;

/**
 * Supported symmetric cipher suites for C-ABI callers.
 */
typedef enum EpkgCipherSuite {
    EPKG_CIPHER_AES_256_GCM = 1,
    EPKG_CIPHER_CHACHA20_POLY1305 = 2
} EpkgCipherSuite;

/**
 * Opaque handle representing a Key Management Provider (Passphrase, Keyfile, or Keystore).
 */
typedef struct EpkgKeyProvider EpkgKeyProvider;

/**
 * Opaque handle representing an in-memory decrypted virtual package archive.
 */
typedef struct EpkgPackageArchive EpkgPackageArchive;

/**
 * Copy the last error message for the current calling thread into the user-supplied buffer.
 * @return Length in bytes written (excluding null terminator), or 0 if no error was set.
 */
int32_t epkg_last_error_message(char *buf, size_t max_len);

/**
 * Free a buffer previously allocated and returned by the ferroseal-ffi library.
 */
void epkg_free_buffer(uint8_t *ptr, size_t len);

/**
 * Securely zeroize a memory buffer across the FFI boundary using volatile writes.
 */
void epkg_zeroize_buffer(uint8_t *ptr, size_t len);

/**
 * Create a local Passphrase Provider (Argon2id KEK derivation).
 * @param passphrase Null-terminated UTF-8 passphrase string.
 * @param salt_ptr Optional 16-byte salt buffer (pass NULL for fresh random generation).
 * @param salt_out Optional 16-byte output buffer to receive the generated/used salt.
 * @param memory_kib Argon2id memory cost in KiB (pass 0 for default 64MB).
 * @param iterations Argon2id iteration count (pass 0 for default 3).
 * @param parallelism Argon2id lanes (pass 0 for default 4).
 * @param out_provider Pointer to store the allocated EpkgKeyProvider handle.
 */
EpkgErrorCode epkg_passphrase_provider_create(
    const char *passphrase,
    const uint8_t *salt_ptr,
    uint8_t *salt_out,
    uint32_t memory_kib,
    uint32_t iterations,
    uint32_t parallelism,
    EpkgKeyProvider **out_provider
);

/**
 * Generate a new 256-bit random keyfile on disk and return an EpkgKeyProvider.
 */
EpkgErrorCode epkg_keyfile_provider_generate(
    const char *path,
    EpkgKeyProvider **out_provider
);

/**
 * Load an existing 256-bit keyfile and return an EpkgKeyProvider.
 */
EpkgErrorCode epkg_keyfile_provider_load(
    const char *path,
    EpkgKeyProvider **out_provider
);

/**
 * Free an opaque EpkgKeyProvider handle allocated by this library.
 */
void epkg_provider_free(EpkgKeyProvider *provider);

/**
 * Encrypt an in-memory buffer into a .epkg container format buffer.
 * Caller MUST release out_buf_ptr with epkg_free_buffer().
 */
EpkgErrorCode epkg_encrypt_buffer(
    const uint8_t *input_ptr,
    size_t input_len,
    const EpkgKeyProvider *provider,
    EpkgCipherSuite cipher_suite,
    uint32_t chunk_size,
    uint8_t **out_buf_ptr,
    size_t *out_buf_len
);

/**
 * Decrypt an in-memory .epkg container format buffer into plaintext.
 * Caller MUST release out_buf_ptr with epkg_free_buffer().
 */
EpkgErrorCode epkg_decrypt_buffer(
    const uint8_t *input_ptr,
    size_t input_len,
    const EpkgKeyProvider *provider,
    uint8_t **out_buf_ptr,
    size_t *out_buf_len
);

/**
 * Encrypt a file from input_path to .epkg container at output_path.
 */
EpkgErrorCode epkg_encrypt_file(
    const char *input_path,
    const char *output_path,
    const EpkgKeyProvider *provider,
    EpkgCipherSuite cipher_suite,
    uint32_t chunk_size
);

/**
 * Decrypt a .epkg container file at input_path to plaintext file at output_path.
 */
EpkgErrorCode epkg_decrypt_file(
    const char *input_path,
    const char *output_path,
    const EpkgKeyProvider *provider
);

/**
 * Rotate the KEK of a container file without payload re-encryption (O(1) header-only rotation).
 */
EpkgErrorCode epkg_rotate_file(
    const char *input_path,
    const char *output_path,
    const EpkgKeyProvider *old_provider,
    const EpkgKeyProvider *new_provider
);

/**
 * Open and decrypt an in-memory package archive from a .epkg container file.
 */
EpkgErrorCode epkg_package_open_file(
    const char *container_path,
    const EpkgKeyProvider *provider,
    EpkgPackageArchive **out_package
);

/**
 * Open and decrypt an in-memory package archive from a .epkg container buffer.
 */
EpkgErrorCode epkg_package_open_buffer(
    const uint8_t *container_ptr,
    size_t container_len,
    const EpkgKeyProvider *provider,
    EpkgPackageArchive **out_package
);

/**
 * Retrieve the JSON-encoded manifest of the package archive.
 * Caller MUST release out_json_ptr with epkg_free_buffer().
 */
EpkgErrorCode epkg_package_list_manifest(
    const EpkgPackageArchive *package,
    uint8_t **out_json_ptr,
    size_t *out_json_len
);

/**
 * Read an individual file entry from the package archive into memory.
 * Caller MUST release out_buf_ptr with epkg_free_buffer().
 */
EpkgErrorCode epkg_package_read_entry(
    const EpkgPackageArchive *package,
    const char *relative_path,
    uint8_t **out_buf_ptr,
    size_t *out_buf_len
);

/**
 * Resolve and read a Python module by dot-separated name (e.g. "mypackage.core").
 * Caller MUST release out_buf_ptr with epkg_free_buffer().
 */
EpkgErrorCode epkg_package_read_python_module(
    const EpkgPackageArchive *package,
    const char *module_name,
    bool *out_is_pkg,
    char *out_rel_path_buf,
    size_t rel_path_buf_len,
    uint8_t **out_buf_ptr,
    size_t *out_buf_len
);

/**
 * Free an opaque EpkgPackageArchive handle allocated by this library.
 */
void epkg_package_free(EpkgPackageArchive *package);

#ifdef __cplusplus
}
#endif

#endif /* EPKG_H */
