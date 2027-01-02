"""
In-Memory PEP 302 / PEP 451 Meta-Path Importer for .epkg virtual package containers.
Decrypts, compiles, and executes Python modules directly in memory without writing files or bytecode to disk.
"""

import sys
import importlib.abc
import importlib.machinery
import importlib.util
from typing import Dict, List, Optional, Any


class EpkgLoader(importlib.abc.ExecutionLoader):
    """
    In-memory module execution loader adhering strictly to PEP 451.
    """

    def __init__(self, fullname: str, archive: Any, rel_path: str, is_package: bool):
        self._fullname = fullname
        self._archive = archive
        self._rel_path = rel_path
        self._is_package = is_package
        self._virtual_filename = f"<epkg:{archive.root_name}/{rel_path}>"

        if is_package:
            # Package namespace root
            pkg_rel_dir = rel_path.rsplit("/", 1)[0] if "/" in rel_path else ""
            self._virtual_path_entry = f"<epkg:{archive.root_name}/{pkg_rel_dir}>"
        else:
            self._virtual_path_entry = None

    def create_module(self, spec: importlib.machinery.ModuleSpec) -> Optional[Any]:
        # Return None to use default module creation mechanism
        return None

    def exec_module(self, module: Any) -> None:
        # In-memory compile() + exec() never writes .pyc files to disk, so we avoid
        # mutating the process-global `sys.dont_write_bytecode` flag across threads.
        raw_bytes = self._archive.read_entry(self._rel_path)
        source_code = raw_bytes.decode("utf-8")

        code_obj = compile(
            source_code,
            self._virtual_filename,
            "exec",
            dont_inherit=True,
        )

        module.__file__ = self._virtual_filename
        module.__loader__ = self
        module.__spec__ = module.__spec__ or importlib.util.spec_from_loader(
            self._fullname, self, is_package=self._is_package, origin=self._virtual_filename
        )
        module.__package__ = self._fullname if self._is_package else self._fullname.rpartition(".")[0]

        if self._is_package:
            module.__path__ = [self._virtual_path_entry]

        exec(code_obj, module.__dict__)

    def get_data(self, path: str) -> bytes:
        """
        Load non-code static assets directly from the in-memory .epkg container.
        Supports standard `importlib.resources` resource extraction, including
        paths joined onto `<epkg:<root>/<dir>>/<asset>`.
        """
        norm_path = path.replace("\\", "/")
        prefix = f"<epkg:{self._archive.root_name}/"
        if norm_path.startswith(prefix):
            # Handle both `<epkg:root/a/b.txt>` and `<epkg:root/a>/b.txt`
            rest = norm_path[len(prefix):]
            if ">" in rest:
                before_gt, after_gt = rest.split(">", 1)
                after_clean = after_gt.lstrip("/")
                norm_path = f"{before_gt.rstrip('/')}/{after_clean}" if after_clean else before_gt.rstrip("/")
            else:
                norm_path = rest

        norm_path = norm_path.lstrip("/")
        parts = [p for p in norm_path.split("/") if p and p != "."]
        if any(p == ".." for p in parts):
            raise ValueError(f"Path traversal is not permitted in package resource: {path!r}")

        candidate = "/".join(parts)
        root_prefix = f"{self._archive.root_name}/"
        if not candidate.startswith(root_prefix) and candidate != self._archive.root_name:
            # Prefer exact archive-relative match first, falling back to root-prefixed lookup
            try:
                return self._archive.read_entry(candidate)
            except KeyError:
                candidate = f"{root_prefix}{candidate}"

        return self._archive.read_entry(candidate)

    def is_package(self, fullname: str) -> bool:
        return self._is_package

    def get_code(self, fullname: str) -> Any:
        raw_bytes = self._archive.read_entry(self._rel_path)
        return compile(raw_bytes.decode("utf-8"), self._virtual_filename, "exec", dont_inherit=True)

    def get_source(self, fullname: str) -> Optional[str]:
        raw_bytes = self._archive.read_entry(self._rel_path)
        return raw_bytes.decode("utf-8")

    def get_filename(self, fullname: str) -> str:
        return self._virtual_filename


class EpkgMetaPathFinder(importlib.abc.MetaPathFinder):
    """
    sys.meta_path Finder that inspects module requests and resolves them against mounted .epkg archives.
    """

    def __init__(self):
        self._mounted_archives: Dict[str, Any] = {}
        self._installed = False

    def register_archive(self, archive: Any) -> None:
        root_name = archive.root_name
        self._mounted_archives[root_name] = archive
        if not self._installed:
            self.install()

    def unregister_archive(self, root_name: str) -> bool:
        if root_name in self._mounted_archives:
            del self._mounted_archives[root_name]
            return True
        return False

    def list_mounted(self) -> List[str]:
        return list(self._mounted_archives.keys())

    def get_archive(self, root_name: str) -> Optional[Any]:
        return self._mounted_archives.get(root_name)

    def install(self) -> None:
        if self not in sys.meta_path:
            # Place at index 0 to prioritize encrypted in-memory packages over filesystem
            sys.meta_path.insert(0, self)
        self._installed = True

    def uninstall(self) -> None:
        if self in sys.meta_path:
            sys.meta_path.remove(self)
        self._installed = False

    def find_spec(
        self,
        fullname: str,
        path: Optional[List[str]] = None,
        target: Optional[Any] = None,
    ) -> Optional[importlib.machinery.ModuleSpec]:
        root_pkg = fullname.split(".", 1)[0]
        archive = self._mounted_archives.get(root_pkg)
        if not archive:
            return None

        # Resolve module in archive manifest
        res = archive.resolve_python_module(fullname)
        if not res:
            return None

        entry, is_package = res
        rel_path = entry["path"]
        origin = f"<epkg:{archive.root_name}/{rel_path}>"

        loader = EpkgLoader(fullname, archive, rel_path, is_package)
        spec = importlib.machinery.ModuleSpec(
            name=fullname,
            loader=loader,
            origin=origin,
            is_package=is_package,
        )

        if is_package:
            pkg_rel_dir = rel_path.rsplit("/", 1)[0] if "/" in rel_path else ""
            spec.submodule_search_locations = [f"<epkg:{archive.root_name}/{pkg_rel_dir}>"]

        return spec


# Singleton instance of the meta-path finder
_FINDER = EpkgMetaPathFinder()


def get_finder() -> EpkgMetaPathFinder:
    return _FINDER
