"""
FerroSeal (.epkg) Python SDK: Offline-first post-quantum streaming file encryption and in-memory package importer.
"""

import ctypes
import json
import os
import sys
from typing import Any, Dict, List, Optional, Tuple


# Locate dynamic library
def _load_lib():
    dll_names = [
        "ferroseal_ffi.dll",
        "libferroseal_ffi.so",
        "libferroseal_ffi.dylib",
        "epkg_ffi.dll",
        "libepkg_ffi.so",
        "libepkg_ffi.dylib",
    ]
    current_dir = os.path.abspath(os.path.dirname(__file__))
    search_paths = [
        current_dir,
        os.path.abspath(os.path.join(os.getcwd(), "target", "debug")),
        os.path.abspath(os.path.join(os.getcwd(), "target", "release")),
    ]
    p = current_dir
    for _ in range(6):
        search_paths.append(os.path.join(p, "target", "debug"))
        search_paths.append(os.path.join(p, "target", "release"))
        p = os.path.dirname(p)

    for path in search_paths:
        for name in dll_names:
            full_path = os.path.abspath(os.path.join(path, name))
            if os.path.exists(full_path):
                return ctypes.CDLL(full_path)
    raise FileNotFoundError(f"Could not find epkg_ffi shared library in search paths: {search_paths}")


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
    ctypes.c_char_p,
    ctypes.c_size_t,
    ctypes.POINTER(EpkgKeyProvider),
    ctypes.c_int32,
    ctypes.c_uint32,
    ctypes.POINTER(ctypes.c_void_p),
    ctypes.POINTER(ctypes.c_size_t),
]
_lib.epkg_encrypt_buffer.restype = ctypes.c_int32

_lib.epkg_decrypt_buffer.argtypes = [
    ctypes.c_char_p,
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
    ctypes.c_char_p,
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
    return buf.value.decode("utf-8")


class KeyProvider:
    def __init__(self, handle):
        self._handle = handle

    @classmethod
    def from_passphrase(
        cls, passphrase: str, memory_kib: int = 0, iterations: int = 0, parallelism: int = 0
    ) -> "KeyProvider":
        handle = ctypes.POINTER(EpkgKeyProvider)()
        res = _lib.epkg_passphrase_provider_create(
            passphrase.encode("utf-8"),
            None,
            None,
            memory_kib,
            iterations,
            parallelism,
            ctypes.byref(handle),
        )
        if res != 0:
            raise RuntimeError(f"Failed to create passphrase provider: {_get_last_error()}")
        return cls(handle)

    @classmethod
    def generate_keyfile(cls, path: str) -> "KeyProvider":
        handle = ctypes.POINTER(EpkgKeyProvider)()
        res = _lib.epkg_keyfile_provider_generate(path.encode("utf-8"), ctypes.byref(handle))
        if res != 0:
            raise RuntimeError(f"Failed to generate keyfile: {_get_last_error()}")
        return cls(handle)

    @classmethod
    def load_keyfile(cls, path: str) -> "KeyProvider":
        handle = ctypes.POINTER(EpkgKeyProvider)()
        res = _lib.epkg_keyfile_provider_load(path.encode("utf-8"), ctypes.byref(handle))
        if res != 0:
            raise RuntimeError(f"Failed to load keyfile: {_get_last_error()}")
        return cls(handle)

    def __del__(self):
        if hasattr(self, "_handle") and self._handle:
            _lib.epkg_provider_free(self._handle)
            self._handle = None


class PackageArchive:
    """
    In-memory decrypted package archive providing direct memory access to virtual module files.
    """

    def __init__(self, handle):
        self._handle = handle
        self._manifest_cache: Optional[Dict[str, Any]] = None
        self._root_name: Optional[str] = None

    @classmethod
    def open_file(cls, container_path: str, provider: KeyProvider) -> "PackageArchive":
        handle = ctypes.POINTER(EpkgPackageArchive)()
        res = _lib.epkg_package_open_file(
            container_path.encode("utf-8"),
            provider._handle,
            ctypes.byref(handle),
        )
        if res != 0:
            raise RuntimeError(f"Failed to open package archive '{container_path}': {_get_last_error()}")
        return cls(handle)

    @classmethod
    def open_buffer(cls, container_data: bytes, provider: KeyProvider) -> "PackageArchive":
        handle = ctypes.POINTER(EpkgPackageArchive)()
        res = _lib.epkg_package_open_buffer(
            container_data,
            len(container_data),
            provider._handle,
            ctypes.byref(handle),
        )
        if res != 0:
            raise RuntimeError(f"Failed to open package archive from buffer: {_get_last_error()}")
        return cls(handle)

    @property
    def manifest(self) -> Dict[str, Any]:
        if self._manifest_cache is None:
            out_ptr = ctypes.c_void_p()
            out_len = ctypes.c_size_t()
            res = _lib.epkg_package_list_manifest(
                self._handle,
                ctypes.byref(out_ptr),
                ctypes.byref(out_len),
            )
            if res != 0:
                raise RuntimeError(f"Failed to read package manifest: {_get_last_error()}")
            try:
                json_bytes = ctypes.string_at(out_ptr, out_len.value)
                self._manifest_cache = json.loads(json_bytes.decode("utf-8"))
            finally:
                _lib.epkg_free_buffer(out_ptr, out_len)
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
            self._handle,
            relative_path.encode("utf-8"),
            ctypes.byref(out_ptr),
            ctypes.byref(out_len),
        )
        if res != 0:
            raise KeyError(f"Failed to read entry '{relative_path}': {_get_last_error()}")
        try:
            return ctypes.string_at(out_ptr, out_len.value)
        finally:
            _lib.epkg_free_buffer(out_ptr, out_len)

    def resolve_python_module(self, module_name: str) -> Optional[Tuple[Dict[str, Any], bool]]:
        rel_path = module_name.replace(".", "/")
        entries = self.list_entries()

        # 1. Package: <module>/__init__.py
        init_path = f"{rel_path}/__init__.py"
        for e in entries:
            if e["path"] == init_path:
                return (e, True)

        # 2. Module: <module>.py
        mod_path = f"{rel_path}.py"
        for e in entries:
            if e["path"] == mod_path:
                return (e, False)

        # 3. Direct match
        for e in entries:
            if e["path"] == rel_path:
                return (e, e.get("is_package", False))

        return None

    def read_python_module(self, module_name: str) -> Tuple[str, bool, bytes]:
        is_pkg = ctypes.c_bool()
        rel_path_buf = ctypes.create_string_buffer(512)
        out_ptr = ctypes.c_void_p()
        out_len = ctypes.c_size_t()

        res = _lib.epkg_package_read_python_module(
            self._handle,
            module_name.encode("utf-8"),
            ctypes.byref(is_pkg),
            rel_path_buf,
            512,
            ctypes.byref(out_ptr),
            ctypes.byref(out_len),
        )
        if res != 0:
            raise ImportError(f"Module '{module_name}' not found: {_get_last_error()}")

        try:
            rel_path = rel_path_buf.value.decode("utf-8")
            data = ctypes.string_at(out_ptr, out_len.value)
            return (rel_path, is_pkg.value, data)
        finally:
            _lib.epkg_free_buffer(out_ptr, out_len)

    def __del__(self):
        if hasattr(self, "_handle") and self._handle:
            _lib.epkg_package_free(self._handle)
            self._handle = None


def encrypt_buffer(data: bytes, provider: KeyProvider, cipher: int = 1, chunk_size: int = 65536) -> bytes:
    out_ptr = ctypes.c_void_p()
    out_len = ctypes.c_size_t()
    res = _lib.epkg_encrypt_buffer(
        data,
        len(data),
        provider._handle,
        cipher,
        chunk_size,
        ctypes.byref(out_ptr),
        ctypes.byref(out_len),
    )
    if res != 0:
        raise RuntimeError(f"Encryption failed: {_get_last_error()}")
    try:
        return ctypes.string_at(out_ptr, out_len.value)
    finally:
        _lib.epkg_free_buffer(out_ptr, out_len)


def decrypt_buffer(container_data: bytes, provider: KeyProvider) -> bytes:
    out_ptr = ctypes.c_void_p()
    out_len = ctypes.c_size_t()
    res = _lib.epkg_decrypt_buffer(
        container_data,
        len(container_data),
        provider._handle,
        ctypes.byref(out_ptr),
        ctypes.byref(out_len),
    )
    if res != 0:
        raise RuntimeError(f"Decryption failed: {_get_last_error()}")
    try:
        return ctypes.string_at(out_ptr, out_len.value)
    finally:
        _lib.epkg_free_buffer(out_ptr, out_len)


def encrypt_file(input_path: str, output_path: str, provider: KeyProvider, cipher: int = 1, chunk_size: int = 65536) -> None:
    res = _lib.epkg_encrypt_file(
        input_path.encode("utf-8"),
        output_path.encode("utf-8"),
        provider._handle,
        cipher,
        chunk_size,
    )
    if res != 0:
        raise RuntimeError(f"File encryption failed: {_get_last_error()}")


def decrypt_file(input_path: str, output_path: str, provider: KeyProvider) -> None:
    res = _lib.epkg_decrypt_file(
        input_path.encode("utf-8"),
        output_path.encode("utf-8"),
        provider._handle,
    )
    if res != 0:
        raise RuntimeError(f"File decryption failed: {_get_last_error()}")


def rotate_file(input_path: str, output_path: str, old_provider: KeyProvider, new_provider: KeyProvider) -> None:
    res = _lib.epkg_rotate_file(
        input_path.encode("utf-8"),
        output_path.encode("utf-8"),
        old_provider._handle,
        new_provider._handle,
    )
    if res != 0:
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
    if provider is None:
        if passphrase is not None:
            provider = KeyProvider.from_passphrase(passphrase)
        elif keyfile is not None:
            provider = KeyProvider.load_keyfile(keyfile)
        else:
            raise ValueError("Either provider, passphrase, or keyfile must be specified to mount .epkg package")

    archive = PackageArchive.open_file(container_path, provider)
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
