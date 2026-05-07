#!/usr/bin/env python3
"""
Purple Suite Module Auto-Loader
===============================
Automatic discovery and registration of modules from filesystem.

Features:
- Directory scanning for Python modules
- Plugin-based architecture with base classes
- Auto-registration by module type (recon, exploit, post, auxiliary)
- Hot-reload support
- Dependency resolution
"""

import os
import sys
import importlib
import importlib.util
import inspect
import logging
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum, auto
from pathlib import Path
from typing import Dict, List, Optional, Type, Any, Callable, Set
from datetime import datetime
import hashlib
import json

logger = logging.getLogger(__name__)


class ModuleCategory(Enum):
    """Module categories for auto-discovery."""
    RECON = "recon"
    EXPLOIT = "exploit"
    POST = "post"
    AUXILIARY = "auxiliary"
    EVASION = "evasion"
    PAYLOAD = "payload"
    ENCODER = "encoder"
    NOP = "nop"
    CLOUD = "cloud"
    LATERAL = "lateral"


class ModulePlatform(Enum):
    """Target platforms."""
    WINDOWS = "windows"
    LINUX = "linux"
    MACOS = "macos"
    MULTI = "multi"
    CLOUD_AWS = "aws"
    CLOUD_AZURE = "azure"
    CLOUD_GCP = "gcp"


class ModuleRank(Enum):
    """Module reliability ranking (Metasploit-style)."""
    EXCELLENT = 500  # Always works, no crash
    GREAT = 400      # Works in most cases
    GOOD = 300       # Works in common cases
    NORMAL = 200     # Works in default config
    AVERAGE = 100    # Works sometimes
    LOW = 50         # Rarely works
    MANUAL = 0       # Requires manual interaction


@dataclass
class ModuleOption:
    """Module configuration option."""
    name: str
    type: str  # string, integer, boolean, address, port, path
    description: str
    required: bool = False
    default: Any = None
    advanced: bool = False
    evasion: bool = False


@dataclass
class ModuleReference:
    """External reference (CVE, URL, etc.)."""
    type: str  # CVE, EDB, URL, OSVDB, BID, MSB
    value: str


@dataclass
class ModuleMetadata:
    """Module metadata for registration."""
    name: str
    full_path: str
    category: ModuleCategory
    description: str
    author: List[str] = field(default_factory=list)
    license: str = "Proprietary"
    platform: List[ModulePlatform] = field(default_factory=list)
    arch: List[str] = field(default_factory=list)
    rank: ModuleRank = ModuleRank.NORMAL
    references: List[ModuleReference] = field(default_factory=list)
    options: List[ModuleOption] = field(default_factory=list)
    targets: List[str] = field(default_factory=list)
    privileged: bool = False
    disclosure_date: Optional[str] = None

    # Runtime
    file_path: str = ""
    file_hash: str = ""
    loaded_at: Optional[datetime] = None
    load_errors: List[str] = field(default_factory=list)


class BaseModule(ABC):
    """
    Base class for all Purple Suite modules.
    All modules must inherit from this class to be auto-discovered.
    """

    # Metadata (override in subclass)
    NAME: str = "base_module"
    DESCRIPTION: str = "Base module - override this"
    AUTHOR: List[str] = ["Unknown"]
    LICENSE: str = "Proprietary"
    CATEGORY: ModuleCategory = ModuleCategory.AUXILIARY
    PLATFORM: List[ModulePlatform] = [ModulePlatform.MULTI]
    ARCH: List[str] = ["x86", "x64"]
    RANK: ModuleRank = ModuleRank.NORMAL
    REFERENCES: List[ModuleReference] = []
    PRIVILEGED: bool = False
    DISCLOSURE_DATE: Optional[str] = None

    def __init__(self):
        self.options: Dict[str, Any] = {}
        self.datastore: Dict[str, Any] = {}
        self._target: Optional[str] = None
        self._session = None

    @classmethod
    def get_options(cls) -> List[ModuleOption]:
        """Return module options. Override in subclass."""
        return []

    @classmethod
    def get_targets(cls) -> List[str]:
        """Return target list. Override in subclass."""
        return []

    def set_option(self, name: str, value: Any) -> bool:
        """Set a module option."""
        self.options[name] = value
        return True

    def get_option(self, name: str, default: Any = None) -> Any:
        """Get a module option."""
        return self.options.get(name, default)

    @property
    def target(self) -> Optional[str]:
        return self._target

    @target.setter
    def target(self, value: str):
        self._target = value

    @abstractmethod
    def check(self) -> bool:
        """Check if target is vulnerable. Return True if exploitable."""
        pass

    @abstractmethod
    def run(self) -> Any:
        """Execute the module."""
        pass

    def cleanup(self):
        """Cleanup after execution."""
        pass


class ReconModule(BaseModule):
    """Base class for reconnaissance modules."""
    CATEGORY = ModuleCategory.RECON

    @abstractmethod
    def scan(self, target: str) -> Dict[str, Any]:
        """Perform reconnaissance scan."""
        pass

    def check(self) -> bool:
        return True  # Recon always "works"

    def run(self) -> Any:
        return self.scan(self.target)


class ExploitModule(BaseModule):
    """Base class for exploit modules."""
    CATEGORY = ModuleCategory.EXPLOIT

    # Exploit-specific metadata
    PAYLOAD_SPACE: int = 4096
    PAYLOAD_BAD_CHARS: bytes = b""
    PAYLOAD_ENCODER: Optional[str] = None

    def __init__(self):
        super().__init__()
        self.payload = None
        self.session_created = False

    @abstractmethod
    def exploit(self) -> bool:
        """Execute the exploit. Return True on success."""
        pass

    def run(self) -> Any:
        if not self.check():
            logger.warning(f"Target does not appear vulnerable to {self.NAME}")
            return False
        return self.exploit()


class PostModule(BaseModule):
    """Base class for post-exploitation modules."""
    CATEGORY = ModuleCategory.POST

    def __init__(self):
        super().__init__()
        self.session = None

    @abstractmethod
    def execute(self, session) -> Any:
        """Execute post-exploitation action."""
        pass

    def check(self) -> bool:
        return self.session is not None

    def run(self) -> Any:
        if not self.session:
            raise ValueError("Post module requires active session")
        return self.execute(self.session)


class AuxiliaryModule(BaseModule):
    """Base class for auxiliary modules (scanners, fuzzers, etc.)."""
    CATEGORY = ModuleCategory.AUXILIARY

    def check(self) -> bool:
        return True

    @abstractmethod
    def run(self) -> Any:
        """Execute auxiliary action."""
        pass


class EvasionModule(BaseModule):
    """Base class for evasion modules."""
    CATEGORY = ModuleCategory.EVASION

    @abstractmethod
    def evade(self, payload: bytes) -> bytes:
        """Apply evasion technique to payload."""
        pass

    def check(self) -> bool:
        return True

    def run(self) -> Any:
        payload = self.get_option("payload", b"")
        return self.evade(payload)


class PayloadModule(BaseModule):
    """Base class for payload generators."""
    CATEGORY = ModuleCategory.PAYLOAD

    @abstractmethod
    def generate(self) -> bytes:
        """Generate payload bytes."""
        pass

    def check(self) -> bool:
        return True

    def run(self) -> Any:
        return self.generate()


class CloudModule(BaseModule):
    """Base class for cloud-specific modules."""
    CATEGORY = ModuleCategory.CLOUD

    CLOUD_PROVIDER: str = "generic"  # aws, azure, gcp

    @abstractmethod
    def enumerate(self) -> Dict[str, Any]:
        """Enumerate cloud resources."""
        pass

    def check(self) -> bool:
        return True

    def run(self) -> Any:
        return self.enumerate()


class LateralModule(BaseModule):
    """Base class for lateral movement modules."""
    CATEGORY = ModuleCategory.LATERAL

    @abstractmethod
    def move(self, source_session, target_host: str) -> Any:
        """Perform lateral movement."""
        pass

    def check(self) -> bool:
        return True

    def run(self) -> Any:
        return self.move(self.session, self.target)


# Module type mapping
MODULE_BASE_CLASSES = {
    ModuleCategory.RECON: ReconModule,
    ModuleCategory.EXPLOIT: ExploitModule,
    ModuleCategory.POST: PostModule,
    ModuleCategory.AUXILIARY: AuxiliaryModule,
    ModuleCategory.EVASION: EvasionModule,
    ModuleCategory.PAYLOAD: PayloadModule,
    ModuleCategory.CLOUD: CloudModule,
    ModuleCategory.LATERAL: LateralModule,
}


@dataclass
class LoadedModule:
    """A loaded and ready-to-use module."""
    metadata: ModuleMetadata
    module_class: Type[BaseModule]
    instance: Optional[BaseModule] = None

    def create_instance(self) -> BaseModule:
        """Create a new instance of this module."""
        self.instance = self.module_class()
        return self.instance


class ModuleRegistry:
    """
    Central registry for all discovered modules.
    Singleton pattern for global access.
    """

    _instance = None

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._initialized = False
        return cls._instance

    def __init__(self):
        if self._initialized:
            return
        self._initialized = True

        self.modules: Dict[str, LoadedModule] = {}
        self.by_category: Dict[ModuleCategory, List[str]] = {
            cat: [] for cat in ModuleCategory
        }
        self.by_platform: Dict[ModulePlatform, List[str]] = {
            plat: [] for plat in ModulePlatform
        }
        self.by_cve: Dict[str, List[str]] = {}
        self.load_errors: List[str] = []
        self._scan_paths: List[Path] = []
        self._file_hashes: Dict[str, str] = {}

    def register(self, module_class: Type[BaseModule], file_path: str = "") -> bool:
        """Register a module class."""
        try:
            # Extract metadata from class attributes
            metadata = ModuleMetadata(
                name=module_class.NAME,
                full_path=f"{module_class.CATEGORY.value}/{module_class.NAME}",
                category=module_class.CATEGORY,
                description=module_class.DESCRIPTION,
                author=module_class.AUTHOR,
                license=module_class.LICENSE,
                platform=module_class.PLATFORM,
                arch=module_class.ARCH,
                rank=module_class.RANK,
                references=module_class.REFERENCES,
                options=module_class.get_options(),
                targets=module_class.get_targets(),
                privileged=module_class.PRIVILEGED,
                disclosure_date=module_class.DISCLOSURE_DATE,
                file_path=file_path,
                loaded_at=datetime.now(),
            )

            # Calculate file hash if path provided
            if file_path and os.path.exists(file_path):
                with open(file_path, 'rb') as f:
                    metadata.file_hash = hashlib.sha256(f.read()).hexdigest()

            loaded = LoadedModule(metadata=metadata, module_class=module_class)
            self.modules[metadata.full_path] = loaded

            # Index by category
            if metadata.full_path not in self.by_category[metadata.category]:
                self.by_category[metadata.category].append(metadata.full_path)

            # Index by platform
            for platform in metadata.platform:
                if metadata.full_path not in self.by_platform[platform]:
                    self.by_platform[platform].append(metadata.full_path)

            # Index by CVE
            for ref in metadata.references:
                if ref.type == "CVE":
                    if ref.value not in self.by_cve:
                        self.by_cve[ref.value] = []
                    if metadata.full_path not in self.by_cve[ref.value]:
                        self.by_cve[ref.value].append(metadata.full_path)

            logger.info(f"Registered module: {metadata.full_path}")
            return True

        except Exception as e:
            error_msg = f"Failed to register {module_class}: {e}"
            self.load_errors.append(error_msg)
            logger.error(error_msg)
            return False

    def unregister(self, full_path: str) -> bool:
        """Unregister a module."""
        if full_path not in self.modules:
            return False

        loaded = self.modules[full_path]
        metadata = loaded.metadata

        # Remove from indices
        if full_path in self.by_category[metadata.category]:
            self.by_category[metadata.category].remove(full_path)

        for platform in metadata.platform:
            if full_path in self.by_platform[platform]:
                self.by_platform[platform].remove(full_path)

        for ref in metadata.references:
            if ref.type == "CVE" and ref.value in self.by_cve:
                if full_path in self.by_cve[ref.value]:
                    self.by_cve[ref.value].remove(full_path)

        del self.modules[full_path]
        return True

    def get(self, full_path: str) -> Optional[LoadedModule]:
        """Get a loaded module by full path."""
        return self.modules.get(full_path)

    def search(self,
               keyword: str = "",
               category: Optional[ModuleCategory] = None,
               platform: Optional[ModulePlatform] = None,
               cve: Optional[str] = None,
               author: Optional[str] = None,
               rank_min: Optional[ModuleRank] = None) -> List[LoadedModule]:
        """Search modules with filters."""
        results = []

        # Start with all modules or filtered by category/platform/cve
        if cve:
            candidates = self.by_cve.get(cve, [])
        elif platform:
            candidates = self.by_platform.get(platform, [])
        elif category:
            candidates = self.by_category.get(category, [])
        else:
            candidates = list(self.modules.keys())

        for full_path in candidates:
            loaded = self.modules.get(full_path)
            if not loaded:
                continue

            meta = loaded.metadata

            # Keyword search
            if keyword:
                keyword_lower = keyword.lower()
                searchable = f"{meta.name} {meta.description} {' '.join(meta.author)}".lower()
                if keyword_lower not in searchable:
                    continue

            # Category filter
            if category and meta.category != category:
                continue

            # Platform filter
            if platform and platform not in meta.platform:
                continue

            # Author filter
            if author:
                author_lower = author.lower()
                if not any(author_lower in a.lower() for a in meta.author):
                    continue

            # Rank filter
            if rank_min and meta.rank.value < rank_min.value:
                continue

            results.append(loaded)

        # Sort by rank (highest first)
        results.sort(key=lambda x: x.metadata.rank.value, reverse=True)
        return results

    def list_by_category(self, category: ModuleCategory) -> List[LoadedModule]:
        """List all modules in a category."""
        return [self.modules[p] for p in self.by_category.get(category, []) if p in self.modules]

    def get_for_cve(self, cve_id: str) -> List[LoadedModule]:
        """Get all modules for a CVE."""
        return [self.modules[p] for p in self.by_cve.get(cve_id, []) if p in self.modules]

    def stats(self) -> Dict[str, Any]:
        """Get registry statistics."""
        return {
            "total_modules": len(self.modules),
            "by_category": {cat.value: len(paths) for cat, paths in self.by_category.items()},
            "by_platform": {plat.value: len(paths) for plat, paths in self.by_platform.items()},
            "cve_coverage": len(self.by_cve),
            "load_errors": len(self.load_errors),
        }


class ModuleLoader:
    """
    Automatic module discovery and loading from filesystem.
    """

    # Standard directory structure
    DEFAULT_PATHS = [
        "modules/recon",
        "modules/exploits",
        "modules/post",
        "modules/auxiliary",
        "modules/evasion",
        "modules/payloads",
        "modules/encoders",
        "modules/cloud",
        "modules/lateral",
    ]

    def __init__(self, registry: Optional[ModuleRegistry] = None):
        self.registry = registry or ModuleRegistry()
        self.base_paths: List[Path] = []
        self._loaded_files: Set[str] = set()

    def add_path(self, path: str):
        """Add a path to scan for modules."""
        p = Path(path)
        if p.exists() and p.is_dir():
            self.base_paths.append(p)
            logger.info(f"Added module path: {path}")
        else:
            logger.warning(f"Module path does not exist: {path}")

    def discover_all(self, base_dir: str = ".") -> int:
        """Discover and load all modules from standard paths."""
        count = 0
        base = Path(base_dir)

        for subpath in self.DEFAULT_PATHS:
            full_path = base / subpath
            if full_path.exists():
                count += self.load_directory(str(full_path))

        return count

    def load_directory(self, directory: str, recursive: bool = True) -> int:
        """Load all modules from a directory."""
        count = 0
        dir_path = Path(directory)

        if not dir_path.exists():
            logger.warning(f"Directory does not exist: {directory}")
            return 0

        pattern = "**/*.py" if recursive else "*.py"

        for py_file in dir_path.glob(pattern):
            # Skip __init__.py and private files
            if py_file.name.startswith("_"):
                continue

            if self.load_file(str(py_file)):
                count += 1

        logger.info(f"Loaded {count} modules from {directory}")
        return count

    def load_file(self, file_path: str) -> bool:
        """Load a single module file."""
        abs_path = os.path.abspath(file_path)

        if abs_path in self._loaded_files:
            logger.debug(f"Module already loaded: {file_path}")
            return False

        try:
            # Create module spec
            spec = importlib.util.spec_from_file_location(
                f"purple_module_{hashlib.md5(abs_path.encode()).hexdigest()[:8]}",
                abs_path
            )

            if spec is None or spec.loader is None:
                return False

            # Load module
            module = importlib.util.module_from_spec(spec)
            sys.modules[spec.name] = module
            spec.loader.exec_module(module)

            # Find and register module classes
            registered = False
            for name, obj in inspect.getmembers(module, inspect.isclass):
                # Skip base classes and imported classes
                if obj.__module__ != spec.name:
                    continue

                # Check if it's a subclass of any module base class
                for base_class in MODULE_BASE_CLASSES.values():
                    if issubclass(obj, base_class) and obj is not base_class:
                        if self.registry.register(obj, abs_path):
                            registered = True
                        break

            if registered:
                self._loaded_files.add(abs_path)
                return True

        except Exception as e:
            error_msg = f"Error loading {file_path}: {e}"
            self.registry.load_errors.append(error_msg)
            logger.error(error_msg)

        return False

    def reload_file(self, file_path: str) -> bool:
        """Reload a module file (hot-reload)."""
        abs_path = os.path.abspath(file_path)

        # Find and unregister existing modules from this file
        to_remove = [
            path for path, loaded in self.registry.modules.items()
            if loaded.metadata.file_path == abs_path
        ]

        for path in to_remove:
            self.registry.unregister(path)

        # Remove from loaded set
        self._loaded_files.discard(abs_path)

        # Reload
        return self.load_file(file_path)

    def check_for_updates(self) -> List[str]:
        """Check for modified module files that need reloading."""
        updated = []

        for full_path, loaded in self.registry.modules.items():
            file_path = loaded.metadata.file_path
            if not file_path or not os.path.exists(file_path):
                continue

            # Calculate current hash
            with open(file_path, 'rb') as f:
                current_hash = hashlib.sha256(f.read()).hexdigest()

            if current_hash != loaded.metadata.file_hash:
                updated.append(file_path)

        return updated

    def hot_reload(self) -> int:
        """Reload all modified modules."""
        updated = self.check_for_updates()
        count = 0

        for file_path in updated:
            if self.reload_file(file_path):
                count += 1
                logger.info(f"Hot-reloaded: {file_path}")

        return count


# Singleton instances
_registry: Optional[ModuleRegistry] = None
_loader: Optional[ModuleLoader] = None


def get_module_registry() -> ModuleRegistry:
    """Get the global module registry."""
    global _registry
    if _registry is None:
        _registry = ModuleRegistry()
    return _registry


def get_module_loader() -> ModuleLoader:
    """Get the global module loader."""
    global _loader
    if _loader is None:
        _loader = ModuleLoader(get_module_registry())
    return _loader


def reset_module_system():
    """Reset the module system (for testing)."""
    global _registry, _loader
    _registry = None
    _loader = None


def auto_load_modules(base_dir: str = ".") -> Dict[str, Any]:
    """
    Convenience function to auto-load all modules.

    Usage:
        from core.module_loader import auto_load_modules

        stats = auto_load_modules("/path/to/purple_suite")
        print(f"Loaded {stats['total_modules']} modules")
    """
    loader = get_module_loader()
    count = loader.discover_all(base_dir)

    registry = get_module_registry()
    stats = registry.stats()
    stats["newly_loaded"] = count

    return stats


def use_module(full_path: str) -> Optional[BaseModule]:
    """
    Get an instance of a module by path.

    Usage:
        from core.module_loader import use_module

        mod = use_module("exploit/windows/smb/ms17_010")
        mod.set_option("RHOSTS", "192.168.1.100")
        if mod.check():
            mod.run()
    """
    registry = get_module_registry()
    loaded = registry.get(full_path)

    if loaded:
        return loaded.create_instance()
    return None


def search_modules(keyword: str = "", **filters) -> List[LoadedModule]:
    """
    Search for modules.

    Usage:
        from core.module_loader import search_modules

        # Find all SMB exploits
        mods = search_modules("smb", category=ModuleCategory.EXPLOIT)

        # Find modules for a CVE
        mods = search_modules(cve="CVE-2017-0144")
    """
    registry = get_module_registry()
    return registry.search(keyword, **filters)


def get_exploits_for_cve(cve_id: str) -> List[LoadedModule]:
    """Get all exploit modules for a CVE."""
    registry = get_module_registry()
    return registry.get_for_cve(cve_id)


# Decorator for easy module registration
def register_module(cls: Type[BaseModule]) -> Type[BaseModule]:
    """
    Decorator to register a module class.

    Usage:
        @register_module
        class MyExploit(ExploitModule):
            NAME = "my_exploit"
            ...
    """
    registry = get_module_registry()
    registry.register(cls)
    return cls
