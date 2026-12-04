"""
Plugin Management System
Plugin loading, management and enrichment dispatch for threat intelligence

Builtin plugins (enrichment.py) always load. Loading Python code from a directory is OFF by
default. Set LIVING_INTEL_ENABLE_EXTERNAL_PLUGINS=true and list directories in
LIVING_INTEL_PLUGIN_DIRS (separated by the OS path separator) to turn it on. Even then a plugin file
must be a regular file inside its directory (no symlinks), writable only by its owner, and, when
LIVING_INTEL_PLUGIN_ALLOWLIST is set, listed there by name. The platform never downloads code, never
runs pip or git, and has no exec based sandbox.
"""
import asyncio
import logging
import importlib
import importlib.util
import inspect
import json  # noqa: F401  (kept for modules that import it from here)
import os
import re
import subprocess  # noqa: F401  (kept for compatibility, nothing here spawns processes)
import sys
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
import importlib.metadata

from . import ioc
from .log_redact import redact_exception
from .platform import ThreatIntelPlugin
from .security import env_flag, env_int

logger = logging.getLogger(__name__)

_PLUGIN_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,63}$")
EXTERNAL_NAMESPACE = "living_intel_external_plugins"


def external_plugins_enabled() -> bool:
    return env_flag("LIVING_INTEL_ENABLE_EXTERNAL_PLUGINS", False)


@dataclass
class PluginInfo:
    """Plugin metadata"""
    name: str
    version: str
    description: str
    author: str
    entry_point: str
    config_schema: Dict = field(default_factory=dict)
    dependencies: List[str] = field(default_factory=list)
    enabled: bool = True
    loaded_at: Optional[datetime] = None
    health: str = "unknown"


class PluginManager:
    """
    Plugin management system. Builtin plugins load always, external plugins only when enabled.
    """
    
    def __init__(self, platform):
        self.platform = platform
        self.plugins: Dict[str, Any] = {}
        self.plugin_info: Dict[str, PluginInfo] = {}
        self._external_sources: Dict[str, Path] = {}
        self._enrich_slots = asyncio.Semaphore(env_int("LIVING_INTEL_ENRICH_CONCURRENCY", 8, 1, 64))
        self.plugin_dirs: List[Path] = self._configured_plugin_dirs()
        self.hook_points = {
            "on_startup": [],
            "on_shutdown": [],
            "on_ingest": [],
            "on_enrich": [],
            "on_alert": [],
            "on_hunt": [],
            "on_feed_processed": [],
            "on_schedule": []
        }

    @staticmethod
    def _configured_plugin_dirs() -> List[Path]:
        """Directories external plugins may load from. Empty unless external plugins are enabled."""
        if not external_plugins_enabled():
            return []
        raw = os.getenv("LIVING_INTEL_PLUGIN_DIRS", "").strip()
        if raw:
            return [Path(p) for p in raw.split(os.pathsep) if p.strip()]
        return [Path("/etc/living_intel/plugins")]
    
    async def load_plugins(self):
        """Load builtin plugins, then external ones when enabled"""
        await self._load_builtin_plugins()
        
        if external_plugins_enabled():
            logger.warning("External plugins are ENABLED. Only load code you trust and control.")
            for plugin_dir in self.plugin_dirs:
                if plugin_dir.is_dir():
                    await self._load_plugins_from_dir(plugin_dir)
        elif any(p.is_dir() for p in (Path("/etc/living_intel/plugins"), Path.home() / ".living_intel" / "plugins")):
            logger.info("Plugin directories exist but external plugins are disabled (LIVING_INTEL_ENABLE_EXTERNAL_PLUGINS)")
        
        logger.info(f"Loaded {len(self.plugins)} plugins")
    
    async def _load_builtin_plugins(self):
        """Load builtin enrichment plugins"""
        # The registry in enrichment.py is the single list of builtin plugins
        from .enrichment import ENRICHMENT_PLUGINS

        builtin_plugins = list(ENRICHMENT_PLUGINS.values())

        for plugin_class in builtin_plugins:
            try:
                plugin = plugin_class(self.platform)
                await self._register_plugin(plugin)
            except Exception as e:
                logger.error("Failed to load builtin plugin %s: %s", plugin_class.__name__, redact_exception(e))

    # External plugin loading (disabled unless explicitly enabled)

    @staticmethod
    def _allowlisted(name: str) -> bool:
        raw = os.getenv("LIVING_INTEL_PLUGIN_ALLOWLIST", "").strip()
        if not raw:
            return True
        return name in {n.strip() for n in raw.split(",") if n.strip()}

    @staticmethod
    def _safe_file(path: Path, root: Path) -> bool:
        """Regular file, no symlink, inside root, not writable by group or others."""
        try:
            if path.is_symlink() or not path.is_file():
                return False
            resolved = path.resolve()
            if root.resolve() not in resolved.parents:
                return False
            mode = path.stat().st_mode
            if mode & 0o022:
                logger.error("Refusing plugin file %s: writable by group or others", path.name)
                return False
            return True
        except OSError:
            return False

    async def _load_plugins_from_dir(self, plugin_dir: Path):
        """Load plugins from a directory"""
        for item in sorted(plugin_dir.iterdir()):
            stem = item.stem if item.is_file() else item.name
            if not _PLUGIN_NAME.match(stem) or not self._allowlisted(stem):
                logger.warning("Skipping plugin entry with a disallowed name: %r", item.name[:64])
                continue
            if item.is_dir() and not item.is_symlink() and (item / "__init__.py").exists():
                await self._load_plugin_from_dir(item, plugin_dir)
            elif item.suffix == ".py" and not item.name.startswith("_"):
                await self._load_plugin_from_file(item, plugin_dir)

    def _exec_module(self, name: str, file: Path, root: Path):
        """Import one plugin file under a private namespace, so it can never replace a stdlib or platform module."""
        if not self._safe_file(file, root):
            raise PermissionError(f"plugin file {file.name} failed safety checks")
        module_name = f"{EXTERNAL_NAMESPACE}.{name}"
        spec = importlib.util.spec_from_file_location(module_name, file)
        if not (spec and spec.loader):
            raise ImportError(f"cannot load {file.name}")
        module = importlib.util.module_from_spec(spec)
        sys.modules[module_name] = module
        try:
            spec.loader.exec_module(module)
        except BaseException:
            sys.modules.pop(module_name, None)
            raise
        return module

    async def _register_from_module(self, module, source: Path) -> bool:
        for _, obj in inspect.getmembers(module, inspect.isclass):
            if issubclass(obj, ThreatIntelPlugin) and obj is not ThreatIntelPlugin and obj.__module__ == module.__name__:
                plugin = obj(self.platform)
                await self._register_plugin(plugin)
                self._external_sources[plugin.name] = source
                return True
        return False
    
    async def _load_plugin_from_dir(self, plugin_dir: Path, root: Path):
        """Load plugin from directory (its __init__.py, or the entry_point named in plugin.json)"""
        try:
            entry = "__init__"
            manifest_path = plugin_dir / "plugin.json"
            if manifest_path.exists() and self._safe_file(manifest_path, root):
                with open(manifest_path) as f:
                    manifest = json.load(f)
                candidate = manifest.get("entry_point", "__init__") if isinstance(manifest, dict) else "__init__"
                if isinstance(candidate, str) and (candidate == "__init__" or _PLUGIN_NAME.match(candidate)):
                    entry = candidate
            file = plugin_dir / f"{entry}.py"
            module = self._exec_module(plugin_dir.name, file, root)
            if not await self._register_from_module(module, file):
                logger.warning("No plugin class found in %s", plugin_dir.name)
        except Exception as e:
            logger.error("Failed to load plugin from %s: %s", plugin_dir.name, redact_exception(e))
    
    async def _load_plugin_from_file(self, plugin_file: Path, root: Path):
        """Load plugin from single Python file"""
        try:
            module = self._exec_module(plugin_file.stem, plugin_file, root)
            if not await self._register_from_module(module, plugin_file):
                logger.warning("No plugin class found in %s", plugin_file.name)
        except Exception as e:
            logger.error("Failed to load plugin from %s: %s", plugin_file.name, redact_exception(e))
    
    async def _register_plugin(self, plugin: 'ThreatIntelPlugin'):
        """Register a plugin"""
        plugin_name = plugin.name
        
        if not isinstance(plugin_name, str) or not _PLUGIN_NAME.match(plugin_name):
            raise ValueError("plugin name must be a short identifier")
        if plugin_name in self.plugins:
            logger.warning(f"Plugin {plugin_name} already registered, replacing")
            self._unhook(self.plugins[plugin_name])
        
        try:
            await plugin.initialize()
            
            self.plugins[plugin.name] = plugin
            self.plugin_info[plugin.name] = PluginInfo(
                name=plugin.name,
                version=str(getattr(plugin, 'version', '1.0.0')),
                description=str(getattr(plugin, 'description', '')),
                author=str(getattr(plugin, 'author', 'Unknown')),
                entry_point=plugin.__class__.__module__,
                enabled=True,
                loaded_at=datetime.now(),
                health="healthy"
            )
            
            # Register hook points
            for hook_name in self.hook_points:
                if hasattr(plugin, hook_name):
                    self.hook_points[hook_name].append(getattr(plugin, hook_name))
            
            logger.info(f"Registered plugin: {plugin.name}")
            
        except Exception as e:
            logger.error("Failed to register plugin %s: %s", plugin.name, redact_exception(e))
            raise

    def _unhook(self, plugin):
        for hook_name, hooks in self.hook_points.items():
            hooks[:] = [h for h in hooks if getattr(h, "__self__", None) is not plugin]
    
    def get_plugin(self, name: str) -> Optional[Any]:
        """Get plugin by name"""
        return self.plugins.get(name)
    
    def get_all_plugins(self) -> Dict[str, Any]:
        return self.plugins.copy()
    
    def get_plugin_info(self, name: str) -> Optional[PluginInfo]:
        return self.plugin_info.get(name)
    
    def list_plugins(self) -> List[PluginInfo]:
        return list(self.plugin_info.values())
    
    def enable_plugin(self, name: str) -> bool:
        """Enable a plugin"""
        if name in self.plugins:
            self.plugins[name].enabled = True
            self.plugin_info[name].enabled = True
            return True
        return False
    
    def disable_plugin(self, name: str) -> bool:
        """Disable a plugin"""
        if name in self.plugins:
            self.plugins[name].enabled = False
            self.plugin_info[name].enabled = False
            return True
        return False
    
    async def reload_plugin(self, name: str) -> bool:
        """Reload a plugin.

        A builtin plugin is cleaned up and created again from its class. Python source is not
        re-imported, so a reload never runs new code. An external plugin is re-read from its
        original file, and only while external plugins are enabled.
        """
        plugin = self.plugins.get(name)
        if plugin is None:
            return False
        
        try:
            source = self._external_sources.get(name)
            if source is not None and not external_plugins_enabled():
                logger.warning("Reload of external plugin %s refused: external plugins are disabled", name)
                return False

            if hasattr(plugin, 'cleanup'):
                await plugin.cleanup()
            self._unhook(plugin)

            if source is None:
                new_plugin = type(plugin)(self.platform)
                self.plugins.pop(name, None)
                self.plugin_info.pop(name, None)
                await self._register_plugin(new_plugin)
                return True

            root = next((d for d in self.plugin_dirs if d.resolve() in source.resolve().parents), None)
            if root is None:
                return False
            self.plugins.pop(name, None)
            self.plugin_info.pop(name, None)
            module = self._exec_module(source.parent.name if source.name == "__init__.py" else source.stem, source, root)
            return await self._register_from_module(module, source)
                    
        except Exception as e:
            logger.error("Failed to reload plugin %s: %s", name, redact_exception(e))
        
        return False
    
    async def execute_hook(self, hook_name: str, *args, **kwargs) -> List[Any]:
        """Execute all registered hooks for a hook point"""
        results = []
        if hook_name in self.hook_points:
            for hook in list(self.hook_points[hook_name]):
                try:
                    if asyncio.iscoroutinefunction(hook):
                        result = await asyncio.wait_for(hook(*args, **kwargs), timeout=30)
                    else:
                        result = hook(*args, **kwargs)
                    results.append(result)
                except Exception as e:
                    logger.error("Hook %s error: %s", hook_name, redact_exception(e))
        return results
    
    async def enrich_item(self, item: Any) -> Any:
        """Run all enrichment plugins on an item.

        The indicator is validated first. A value that is not a well formed IOC is returned as is and
        no outbound request is made for it. Each plugin has a time limit, and one failing plugin
        never stops the rest.
        """
        if not ioc.validate_ioc(getattr(item, "type", None), getattr(item, "value", None)):
            return item
        async with self._enrich_slots:
            for plugin in list(self.plugins.values()):
                if plugin.enabled and hasattr(plugin, 'enrich'):
                    try:
                        item = await asyncio.wait_for(plugin.enrich(item), timeout=45)
                    except asyncio.CancelledError:
                        raise
                    except Exception as e:
                        logger.error("Enrichment error in %s: %s", plugin.name, redact_exception(e))
        return item
    
    async def run_hunt(self, query: Dict) -> List[Any]:
        """Run threat hunting across all plugins"""
        results = []
        for plugin in list(self.plugins.values()):
            if plugin.enabled and hasattr(plugin, 'hunt'):
                try:
                    found = await asyncio.wait_for(plugin.hunt(query), timeout=60)
                    results.extend(found[:500])
                except asyncio.CancelledError:
                    raise
                except Exception as e:
                    logger.error("Hunt error in %s: %s", plugin.name, redact_exception(e))
        return results[:1000]
    
    async def cleanup(self):
        """Cleanup all plugins"""
        for plugin in list(self.plugins.values()):
            try:
                if hasattr(plugin, 'cleanup'):
                    await plugin.cleanup()
            except Exception as e:
                logger.error("Plugin cleanup error for %s: %s", plugin.name, redact_exception(e))
    
    def get_hook_points(self) -> Dict[str, List]:
        return {k: len(v) for k, v in self.hook_points.items()}


# Plugin decorators
def plugin_hook(hook_name: str):
    """Decorator to register a function as a hook"""
    def decorator(func):
        func._plugin_hook = hook_name
        return func
    return decorator


def plugin_config(schema: Dict):
    """Decorator to define plugin configuration schema"""
    def decorator(cls):
        cls.config_schema = schema
        return cls
    return decorator


def plugin_depends_on(*dependencies):
    """Decorator to declare plugin dependencies"""
    def decorator(cls):
        cls.dependencies = dependencies
        return cls
    return decorator


class PluginDiscovery:
    """Discover installed plugins. It never installs or downloads anything."""
    
    @staticmethod
    def discover_entry_points(group: str = "living_intel.plugins") -> List[Dict]:
        """List plugins that are already installed and registered through entry points"""
        plugins = []
        try:
            for entry_point in importlib.metadata.entry_points(group=group):
                plugins.append({
                    "name": entry_point.name,
                    "module": entry_point.module,
                    "attrs": entry_point.attrs
                })
        except Exception as e:
            logger.error("Entry point discovery failed: %s", redact_exception(e))
        return plugins
    
    @staticmethod
    async def load_from_pypi(package_name: str) -> bool:
        """Removed. Installing a package runs its code, so the platform does not do it.
        Install plugins when the image is built."""
        logger.warning("Plugin installation from PyPI is not supported. Add the package to the image instead.")
        return False
    
    @staticmethod
    async def load_from_git(repo_url: str, branch: str = "main", path: str = None) -> bool:
        """Removed for the same reason as load_from_pypi."""
        logger.warning("Plugin installation from git is not supported. Add the code to the image instead.")
        return False


class PluginSandbox:
    """Kept so imports keep working. Python cannot be sandboxed with a builtins whitelist (getattr
    reaches everything through object.__subclasses__), so execution is refused."""
    
    def __init__(self, plugin_name: str, allowed_modules: List[str] = None):
        self.plugin_name = plugin_name
        self.allowed_modules = allowed_modules or []
    
    def create_sandbox(self, code: str) -> Dict:
        raise PermissionError("in process code sandboxing is not supported")
    
    def execute_safe(self, code: str, locals_dict: Dict = None) -> Any:
        raise PermissionError("in process code sandboxing is not supported")
