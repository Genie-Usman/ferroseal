"""
FerroSeal (.epkg) Python SDK: Offline-first post-quantum streaming file encryption and in-memory package importer.
"""

import ctypes
import ctypes.util
import json
import os
from typing import Any, Dict, List, Optional, Tuple


EPKG_OK = 0
EPKG_ERR_BUFFER_TOO_SMALL = -6


# Locate dynamic library safely (never search untrusted current working directory)
def _load_lib():
    explicit = os.environ.get("FERROSEAL_FFI_LIB")
    if explicit:
        full_path = os.path.abspath(explicit)
        if os.path.isfile(full_path):
            return ctypes.CDLL(full_path)
        raise FileNotFoundError(
            f"FERROSEAL_FFI_LIB points to a missing file: {full_path}"
        )

    dll_names = [
        "ferroseal_ffi.dll",
        "libferroseal_ffi.so",
        "libferroseal_ffi.dylib",
    ]
    current_dir = os.path.abspath(os.path.dirname(__file__))
    search_paths = [current_dir]

    # For in-tree source checkouts only: traverse upward relative to this module file
    p = current_dir
    for _ in range(6):
        search_paths.append(os.path.join(p, "target", "release"))
        search_paths.append(os.path.join(p, "target", "debug"))
        parent = os.path.dirname(p)
        if parent == p:
            break
        p = parent

    for path in search_paths:
        for name in dll_names:
            full_path = os.path.abspath(os.path.join(path, name))
            if os.path.isfile(full_path):
                return ctypes.CDLL(full_path)

    system_lib = ctypes.util.find_library("ferroseal_ffi")
    if system_lib:
        return ctypes.CDLL(system_lib)

    raise FileNotFoundError(
        "Could not find ferroseal_ffi shared library. Build with "
        "`cargo build --release -p ferroseal-ffi` or set FERROSEAL_FFI_LIB. "
        f"Searched: {search_paths}"
    )


_lib = _load_lib()


# C types
class EpkgKeyProvider(ctypes.Structure):
    pass


class EpkgPackageArchive(ctypes.Structure):
    pass


_lib.epkg_last_error_message.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
_lib.epkg_last_error_message.restype = ctypes.c_int32

_lib.epkg_free_buffer.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
_lib.epkg_free_buffer.restype = None

_lib.epkg_zeroize_buffer.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
_lib.epkg_zeroize_buffer.restype = None

_lib.epkg_passphrase_provider_create.argtypes = [
    ctypes.c_char_p,
    ctypes.c_char_p,
    ctypes.c_char_p,
    ctypes.c_uint32,
    ctypes.c_uint32,
    ctypes.c_uint32,
    ctypes.POINTER(ctypes.POINTER(EpkgKeyProvider)),
]
_lib.epkg_passphrase_provider_create.restype = ctypes.c_int32

_lib.epkg_keyfile_provider_generate.argtypes = [
    ctypes.c_char_p,
    ctypes.POINTER(ctypes.POINTER(EpkgKeyProvider)),
]
_lib.epkg_keyfile_provider_generate.restype = ctypes.c_int32

_lib.epkg_keyfile_provider_load.argtypes = [
    ctypes.c_char_p,
    ctypes.POINTER(ctypes.POINTER(EpkgKeyProvider)),
]
_lib.epkg_keyfile_provider_load.restype = ctypes.c_int32

_lib.epkg_provider_free.argtypes = [ctypes.POINTER(EpkgKeyProvider)]
_lib.epkg_provider_free.restype = None

_lib.epkg_encrypt_buffer.argtypes = [
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.POINTER(EpkgKeyProvider),
    ctypes.c_int32,
    ctypes.c_uint32,
    ctypes.POINTER(ctypes.c_void_p),
    ctypes.POINTER(ctypes.c_size_t),
]
_lib.epkg_encrypt_buffer.restype = ctypes.c_int32

_lib.epkg_decrypt_buffer.argtypes = [
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.POINTER(EpkgKeyProvider),
    ctypes.POINTER(ctypes.c_void_p),
    ctypes.POINTER(ctypes.c_size_t),
]
_lib.epkg_decrypt_buffer.restype = ctypes.c_int32

_lib.epkg_encrypt_file.argtypes = [
    ctypes.c_char_p,
    ctypes.c_char_p,
    ctypes.POINTER(EpkgKeyProvider),
    ctypes.c_int32,
    ctypes.c_uint32,
]
_lib.epkg_encrypt_file.restype = ctypes.c_int32

_lib.epkg_decrypt_file.argtypes = [
    ctypes.c_char_p,
    ctypes.c_char_p,
    ctypes.POINTER(EpkgKeyProvider),
]
_lib.epkg_decrypt_file.restype = ctypes.c_int32

_lib.epkg_rotate_file.argtypes = [
    ctypes.c_char_p,
    ctypes.c_char_p,
    ctypes.POINTER(EpkgKeyProvider),
    ctypes.POINTER(EpkgKeyProvider),
]
_lib.epkg_rotate_file.restype = ctypes.c_int32

# Package archive C-ABI bindings
_lib.epkg_package_open_file.argtypes = [
    ctypes.c_char_p,
    ctypes.POINTER(EpkgKeyProvider),
    ctypes.POINTER(ctypes.POINTER(EpkgPackageArchive)),
]
_lib.epkg_package_open_file.restype = ctypes.c_int32

_lib.epkg_package_open_buffer.argtypes = [
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.POINTER(EpkgKeyProvider),
    ctypes.POINTER(ctypes.POINTER(EpkgPackageArchive)),
]
_lib.epkg_package_open_buffer.restype = ctypes.c_int32

_lib.epkg_package_list_manifest.argtypes = [
    ctypes.POINTER(EpkgPackageArchive),
    ctypes.POINTER(ctypes.c_void_p),
    ctypes.POINTER(ctypes.c_size_t),
]
_lib.epkg_package_list_manifest.restype = ctypes.c_int32

_lib.epkg_package_read_entry.argtypes = [
    ctypes.POINTER(EpkgPackageArchive),
    ctypes.c_char_p,
    ctypes.POINTER(ctypes.c_void_p),
    ctypes.POINTER(ctypes.c_size_t),
]
_lib.epkg_package_read_entry.restype = ctypes.c_int32

_lib.epkg_package_read_python_module.argtypes = [
    ctypes.POINTER(EpkgPackageArchive),
    ctypes.c_char_p,
    ctypes.POINTER(ctypes.c_bool),
    ctypes.c_char_p,
    ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_void_p),
    ctypes.POINTER(ctypes.c_size_t),
]
_lib.epkg_package_read_python_module.restype = ctypes.c_int32

_lib.epkg_package_free.argtypes = [ctypes.POINTER(EpkgPackageArchive)]
_lib.epkg_package_free.restype = None


def _get_last_error() -> str:
    buf = ctypes.create_string_buffer(1024)
    _lib.epkg_last_error_message(buf, 1024)
    return buf.value.decode("utf-8", errors="replace")


def _copy_and_free_buffer(
    out_ptr: ctypes.c_void_p,
    out_len: ctypes.c_size_t,
    *,
    zeroize: bool = False,
) -> bytes:
    """Copy a Rust-allocated FFI buffer using full size_t indexing, then zeroize/free."""
    ptr_val = out_ptr.value
    length = out_len.value
    try:
        if not ptr_val or length == 0:
            return b""
        dest = bytearray(length)
        dest_view = (ctypes.c_ubyte * length).from_buffer(dest)
        ctypes.memmove(ctypes.addressof(dest_view), ptr_val, length)
        return bytes(dest)
    finally:
        if ptr_val and length > 0:
            if zeroize:
                _lib.epkg_zeroize_buffer(out_ptr, out_len)
            _lib.epkg_free_buffer(out_ptr, out_len)


def _bytes_ptr_and_len(data: bytes) -> Tuple[ctypes.c_void_p, int]:
    """Return a valid C pointer and length for a bytes-like payload (including empty)."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("data must be bytes-like")
    raw = bytes(data) if not isinstance(data, bytes) else data
    if len(raw) == 0:
        return (ctypes.c_void_p(0), 0)
    return (ctypes.cast(ctypes.c_char_p(raw), ctypes.c_void_p), len(raw))


class KeyProvider:
    def __init__(self, handle):
        self._handle = handle
        self._free_fn = _lib.epkg_provider_free

    def _require_handle(self):
        if not self._handle:
            raise ValueError("KeyProvider handle has been closed")
        return self._handle

    @classmethod
    def from_passphrase(
        cls, passphrase: str, memory_kib: int = 0, iterations: int = 0, parallelism: int = 0
    ) -> "KeyProvider":
        if not isinstance(passphrase, str) or not passphrase:
            raise ValueError("passphrase must be a non-empty string")
        encoded = passphrase.encode("utf-8")
        c_pass = ctypes.create_string_buffer(encoded)
        handle = ctypes.POINTER(EpkgKeyProvider)()
        try:
            res = _lib.epkg_passphrase_provider_create(
                c_pass,
                None,
                None,
                memory_kib,
                iterations,
                parallelism,
                ctypes.byref(handle),
            )
            if res != EPKG_OK:
                raise RuntimeError(f"Failed to create passphrase provider: {_get_last_error()}")
            return cls(handle)
        finally:
            _lib.epkg_zeroize_buffer(ctypes.byref(c_pass), len(c_pass))

    @classmethod
    def generate_keyfile(cls, path: str) -> "KeyProvider":
        handle = ctypes.POINTER(EpkgKeyProvider)()
        res = _lib.epkg_keyfile_provider_generate(path.encode("utf-8"), ctypes.byref(handle))
        if res != EPKG_OK:
            raise RuntimeError(f"Failed to generate keyfile: {_get_last_error()}")
        return cls(handle)

    @classmethod
    def load_keyfile(cls, path: str) -> "KeyProvider":
        handle = ctypes.POINTER(EpkgKeyProvider)()
        res = _lib.epkg_keyfile_provider_load(path.encode("utf-8"), ctypes.byref(handle))
        if res != EPKG_OK:
            raise RuntimeError(f"Failed to load keyfile: {_get_last_error()}")
        return cls(handle)

    def close(self) -> None:
        handle = getattr(self, "_handle", None)
        free_fn = getattr(self, "_free_fn", None)
        if handle and free_fn:
            free_fn(handle)
            self._handle = None

    def __enter__(self) -> "KeyProvider":
        self._require_handle()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    def __del__(self):
        self.close()


class PackageArchive:
    """
    In-memory decrypted package archive providing direct memory access to virtual module files.
    """

    def __init__(self, handle):
        self._handle = handle
        self._free_fn = _lib.epkg_package_free
        self._manifest_cache: Optional[Dict[str, Any]] = None
        self._root_name: Optional[str] = None

    def _require_handle(self):
        if not self._handle:
            raise ValueError("PackageArchive handle has been closed")
        return self._handle

    @classmethod
    def open_file(cls, container_path: str, provider: KeyProvider) -> "PackageArchive":
        handle = ctypes.POINTER(EpkgPackageArchive)()
        res = _lib.epkg_package_open_file(
            container_path.encode("utf-8"),
            provider._require_handle(),
            ctypes.byref(handle),
        )
        if res != EPKG_OK:
            raise RuntimeError(f"Failed to open package archive '{container_path}': {_get_last_error()}")
        return cls(handle)

    @classmethod
    def open_buffer(cls, container_data: bytes, provider: KeyProvider) -> "PackageArchive":
        raw = bytes(container_data)
        ptr, length = _bytes_ptr_and_len(raw)
        handle = ctypes.POINTER(EpkgPackageArchive)()
        res = _lib.epkg_package_open_buffer(
            ptr,
            length,
            provider._require_handle(),
            ctypes.byref(handle),
        )
        if res != EPKG_OK:
            raise RuntimeError(f"Failed to open package archive from buffer: {_get_last_error()}")
        return cls(handle)

    @property
    def manifest(self) -> Dict[str, Any]:
        if self._manifest_cache is None:
            out_ptr = ctypes.c_void_p()
            out_len = ctypes.c_size_t()
            res = _lib.epkg_package_list_manifest(
                self._require_handle(),
                ctypes.byref(out_ptr),
                ctypes.byref(out_len),
            )
            if res != EPKG_OK:
                raise RuntimeError(f"Failed to read package manifest: {_get_last_error()}")
            json_bytes = _copy_and_free_buffer(out_ptr, out_len, zeroize=False)
            self._manifest_cache = json.loads(json_bytes.decode("utf-8"))
        return self._manifest_cache

    @property
    def root_name(self) -> str:
        if self._root_name is None:
            self._root_name = self.manifest.get("root_name", "package")
        return self._root_name

    def list_entries(self) -> List[Dict[str, Any]]:
        return self.manifest.get("entries", [])

    def read_entry(self, relative_path: str) -> bytes:
        out_ptr = ctypes.c_void_p()
        out_len = ctypes.c_size_t()
        res = _lib.epkg_package_read_entry(
            self._require_handle(),
            relative_path.encode("utf-8"),
            ctypes.byref(out_ptr),
            ctypes.byref(out_len),
        )
        if res != EPKG_OK:
            raise KeyError(f"Failed to read entry '{relative_path}': {_get_last_error()}")
        return _copy_and_free_buffer(out_ptr, out_len, zeroize=True)

    def resolve_python_module(self, module_name: str) -> Optional[Tuple[Dict[str, Any], bool]]:
        rel_path = module_name.replace(".", "/")
        entries = self.list_entries()

        # 1. Package: <module>/__init__.py
        init_path = f"{rel_path}/__init__.py"
        for e in entries:
            if not e.get("is_dir", False) and e["path"] == init_path:
                return (e, True)

        # 2. Module: <module>.py
        mod_path = f"{rel_path}.py"
        for e in entries:
            if not e.get("is_dir", False) and e["path"] == mod_path:
                return (e, False)

        # 3. Direct non-directory file match only
        for e in entries:
            if not e.get("is_dir", False) and e["path"] == rel_path:
                return (e, bool(e.get("is_package", False)))

        return None

    def read_python_module(self, module_name: str) -> Tuple[str, bool, bytes]:
        is_pkg = ctypes.c_bool()
        out_ptr = ctypes.c_void_p()
        out_len = ctypes.c_size_t()

        buf_size = 512
        rel_path_buf = ctypes.create_string_buffer(buf_size)
        res = _lib.epkg_package_read_python_module(
            self._require_handle(),
            module_name.encode("utf-8"),
            ctypes.byref(is_pkg),
            rel_path_buf,
            buf_size,
            ctypes.byref(out_ptr),
            ctypes.byref(out_len),
        )
        if res == EPKG_ERR_BUFFER_TOO_SMALL:
            buf_size = 4096
            rel_path_buf = ctypes.create_string_buffer(buf_size)
            res = _lib.epkg_package_read_python_module(
                self._require_handle(),
                module_name.encode("utf-8"),
                ctypes.byref(is_pkg),
                rel_path_buf,
                buf_size,
                ctypes.byref(out_ptr),
                ctypes.byref(out_len),
            )
        if res != EPKG_OK:
            raise ImportError(f"Module '{module_name}' not found: {_get_last_error()}")

        rel_path = rel_path_buf.value.decode("utf-8")
        data = _copy_and_free_buffer(out_ptr, out_len, zeroize=True)
        return (rel_path, is_pkg.value, data)

    def close(self) -> None:
        handle = getattr(self, "_handle", None)
        free_fn = getattr(self, "_free_fn", None)
        if handle and free_fn:
            free_fn(handle)
            self._handle = None

    def __enter__(self) -> "PackageArchive":
        self._require_handle()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    def __del__(self):
        self.close()


def encrypt_buffer(data: bytes, provider: KeyProvider, cipher: int = 1, chunk_size: int = 65536) -> bytes:
    if cipher not in (1, 2):
        raise ValueError(f"Invalid cipher suite: {cipher} (expected 1=AES-256-GCM or 2=ChaCha20-Poly1305)")
    raw = bytes(data)
    ptr, length = _bytes_ptr_and_len(raw)
    out_ptr = ctypes.c_void_p()
    out_len = ctypes.c_size_t()
    res = _lib.epkg_encrypt_buffer(
        ptr,
        length,
        provider._require_handle(),
        cipher,
        chunk_size,
        ctypes.byref(out_ptr),
        ctypes.byref(out_len),
    )
    if res != EPKG_OK:
        raise RuntimeError(f"Encryption failed: {_get_last_error()}")
    return _copy_and_free_buffer(out_ptr, out_len, zeroize=False)


def decrypt_buffer(container_data: bytes, provider: KeyProvider) -> bytes:
    raw = bytes(container_data)
    if len(raw) == 0:
        raise ValueError("container_data must not be empty")
    ptr, length = _bytes_ptr_and_len(raw)
    out_ptr = ctypes.c_void_p()
    out_len = ctypes.c_size_t()
    res = _lib.epkg_decrypt_buffer(
        ptr,
        length,
        provider._require_handle(),
        ctypes.byref(out_ptr),
        ctypes.byref(out_len),
    )
    if res != EPKG_OK:
        raise RuntimeError(f"Decryption failed: {_get_last_error()}")
    return _copy_and_free_buffer(out_ptr, out_len, zeroize=True)


def encrypt_file(input_path: str, output_path: str, provider: KeyProvider, cipher: int = 1, chunk_size: int = 65536) -> None:
    if cipher not in (1, 2):
        raise ValueError(f"Invalid cipher suite: {cipher} (expected 1=AES-256-GCM or 2=ChaCha20-Poly1305)")
    res = _lib.epkg_encrypt_file(
        input_path.encode("utf-8"),
        output_path.encode("utf-8"),
        provider._require_handle(),
        cipher,
        chunk_size,
    )
    if res != EPKG_OK:
        raise RuntimeError(f"File encryption failed: {_get_last_error()}")


def decrypt_file(input_path: str, output_path: str, provider: KeyProvider) -> None:
    res = _lib.epkg_decrypt_file(
        input_path.encode("utf-8"),
        output_path.encode("utf-8"),
        provider._require_handle(),
    )
    if res != EPKG_OK:
        raise RuntimeError(f"File decryption failed: {_get_last_error()}")


def rotate_file(input_path: str, output_path: str, old_provider: KeyProvider, new_provider: KeyProvider) -> None:
    res = _lib.epkg_rotate_file(
        input_path.encode("utf-8"),
        output_path.encode("utf-8"),
        old_provider._require_handle(),
        new_provider._require_handle(),
    )
    if res != EPKG_OK:
        raise RuntimeError(f"Key rotation failed: {_get_last_error()}")


# In-Memory Import Hooks Integration
from .importer import get_finder, EpkgLoader, EpkgMetaPathFinder


def mount(
    container_path: str,
    provider: Optional[KeyProvider] = None,
    passphrase: Optional[str] = None,
    keyfile: Optional[str] = None,
) -> PackageArchive:
    """
    Mount an encrypted .epkg package archive in-memory and register it into `sys.meta_path`.
    Allows standard `import <package>` to transparently execute encrypted code from RAM.
    """
    owned_provider = False
    if provider is None:
        if passphrase is not None:
            provider = KeyProvider.from_passphrase(passphrase)
            owned_provider = True
        elif keyfile is not None:
            provider = KeyProvider.load_keyfile(keyfile)
            owned_provider = True
        else:
            raise ValueError("Either provider, passphrase, or keyfile must be specified to mount .epkg package")

    try:
        archive = PackageArchive.open_file(container_path, provider)
    finally:
        if owned_provider:
            provider.close()

    finder = get_finder()
    finder.register_archive(archive)
    return archive


def unmount(root_name: str) -> bool:
    """
    Unmount an in-memory package archive by its root package name.
    """
    return get_finder().unregister_archive(root_name)


def list_mounted() -> List[str]:
    """
    List all currently mounted in-memory package root names.
    """
    return get_finder().list_mounted()
