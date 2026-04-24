#!/usr/bin/env python3
"""
Plugin Metadata Extraction and Caching
Extracts WordPress plugin headers and caches results for incremental scanning
"""

import re
import hashlib
import json
from pathlib import Path
from typing import Dict, Any, Optional, List
from datetime import datetime
import logging

logger = logging.getLogger(__name__)


class PluginMetadataExtractor:
    """Extract WordPress plugin metadata from PHP headers"""
    
    def __init__(self, cache_dir: Optional[Path] = None):
        self.cache_dir = cache_dir or Path("./output/metadata_cache")
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.metadata_cache: Dict[str, Dict[str, Any]] = {}
        self._file_content_cache: Dict[str, str] = {}
    
    def extract(self, plugin_path: Path) -> Dict[str, Any]:
        """Extract plugin metadata from main PHP file"""
        
        cache_key = str(plugin_path.resolve())
        
        # Check memory cache
        if cache_key in self.metadata_cache:
            return self.metadata_cache[cache_key]
        
        metadata = {
            "name": plugin_path.name,
            "slug": plugin_path.name,
            "version": "unknown",
            "author": "unknown",
            "author_uri": "",
            "description": "",
            "requires_wp": "",
            "requires_php": "",
            "tested_up_to": "",
            "main_file": None,
            "text_domain": "",
            "plugin_uri": "",
            "license": "",
            "network": False
        }
        
        # Common main file names (ordered by likelihood)
        common_names = [
            plugin_path.name + '.php',
            plugin_path.name.replace('-', '_') + '.php',
            plugin_path.name.replace('_', '-') + '.php',
            'index.php',
            'plugin.php',
            'main.php',
        ]
        
        # Try common locations first
        for name in common_names:
            php_file = plugin_path / name
            if php_file.exists():
                if self._extract_from_file(php_file, plugin_path, metadata):
                    break
        
        # Fallback: search root PHP files
        if metadata["main_file"] is None:
            for php_file in list(plugin_path.glob("*.php"))[:20]:
                if self._extract_from_file(php_file, plugin_path, metadata):
                    break
        
        self.metadata_cache[cache_key] = metadata
        return metadata
    
    def _extract_from_file(self, php_file: Path, plugin_path: Path, 
                           metadata: Dict[str, Any]) -> bool:
        """Extract metadata from a single PHP file"""
        
        try:
            content = self._get_file_content(php_file)
            if not content or "Plugin Name:" not in content:
                return False
            
            try:
                metadata["main_file"] = str(php_file.relative_to(plugin_path))
            except ValueError:
                metadata["main_file"] = str(php_file)
            
            # WordPress plugin header patterns
            headers = {
                "name": r'Plugin Name:\s*(.+)',
                "plugin_uri": r'Plugin URI:\s*(.+)',
                "version": r'Version:\s*(.+)',
                "author": r'Author:\s*(.+)',
                "author_uri": r'Author URI:\s*(.+)',
                "description": r'Description:\s*(.+)',
                "requires_wp": r'Requires at least:\s*(.+)',
                "tested_up_to": r'Tested up to:\s*(.+)',
                "requires_php": r'Requires PHP:\s*(.+)',
                "text_domain": r'Text Domain:\s*(.+)',
                "license": r'License:\s*(.+)',
            }
            
            for key, pattern in headers.items():
                if match := re.search(pattern, content, re.IGNORECASE):
                    value = match.group(1).strip()
                    # Clean up common issues
                    value = re.sub(r'\s*\*+/?.*$', '', value)  # Remove */ and comments
                    metadata[key] = value
            
            # Check for network plugin
            if re.search(r'Network:\s*true', content, re.IGNORECASE):
                metadata["network"] = True
            
            return True
            
        except Exception as e:
            logger.debug(f"Error extracting from {php_file}: {e}")
            return False
    
    def _get_file_content(self, file_path: Path) -> Optional[str]:
        """Get file content with caching"""
        
        key = str(file_path)
        if key in self._file_content_cache:
            return self._file_content_cache[key]
        
        try:
            content = file_path.read_text(encoding='utf-8', errors='ignore')
            # Only cache first 50KB for metadata extraction
            self._file_content_cache[key] = content[:50000]
            return content
        except Exception:
            return None
    
    def extract_all(self, plugins: List[Path]) -> Dict[str, Dict[str, Any]]:
        """Extract metadata from multiple plugins"""
        
        results = {}
        for plugin_path in plugins:
            results[plugin_path.name] = self.extract(plugin_path)
        
        return results


class IncrementalScanCache:
    """Cache scan results for incremental scanning"""
    
    def __init__(self, cache_dir: Path):
        self.cache_dir = cache_dir / "scan_cache"
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.index_file = self.cache_dir / "cache_index.json"
        self.index = self._load_index()
    
    def _load_index(self) -> Dict[str, Any]:
        """Load cache index"""
        if self.index_file.exists():
            try:
                return json.loads(self.index_file.read_text())
            except Exception:
                pass
        return {}
    
    def _save_index(self) -> None:
        """Save cache index"""
        self.index_file.write_text(json.dumps(self.index, indent=2))
    
    def calculate_plugin_hash(self, plugin_path: Path) -> str:
        """Calculate hash of plugin contents for change detection"""
        
        hasher = hashlib.sha256()
        
        try:
            # Hash all PHP files
            for php_file in sorted(plugin_path.rglob("*.php")):
                try:
                    hasher.update(php_file.read_bytes())
                except Exception:
                    continue
            
            return hasher.hexdigest()[:16]
        except Exception:
            # Fallback to modification time
            return str(plugin_path.stat().st_mtime)
    
    def is_cached(self, plugin_name: str, plugin_hash: str) -> bool:
        """Check if plugin scan is cached and still valid"""
        
        cached = self.index.get(plugin_name)
        if cached and cached.get('hash') == plugin_hash:
            return True
        return False
    
    def get_cached_result(self, plugin_name: str) -> Optional[Dict[str, Any]]:
        """Get cached scan result"""
        
        cache_file = self.cache_dir / f"{plugin_name}.json"
        if cache_file.exists():
            try:
                return json.loads(cache_file.read_text())
            except Exception:
                pass
        return None
    
    def save_result(self, plugin_path: Path, results: Dict[str, Any]) -> None:
        """Save scan result to cache"""
        
        plugin_name = plugin_path.name
        plugin_hash = self.calculate_plugin_hash(plugin_path)
        
        # Save result
        cache_file = self.cache_dir / f"{plugin_name}.json"
        cache_file.write_text(json.dumps(results, default=str, indent=2))
        
        # Update index
        self.index[plugin_name] = {
            'hash': plugin_hash,
            'cached_at': datetime.now().isoformat(),
            'findings_count': len(results.get('findings', []))
        }
        self._save_index()
    
    def get_changed_plugins(self, plugins: List[Path]) -> List[Path]:
        """Get list of plugins that have changed since last scan"""
        
        changed = []
        for plugin_path in plugins:
            plugin_hash = self.calculate_plugin_hash(plugin_path)
            if not self.is_cached(plugin_path.name, plugin_hash):
                changed.append(plugin_path)
        
        logger.info(f"[Cache] {len(changed)}/{len(plugins)} plugins need scanning")
        return changed
    
    def clear(self) -> None:
        """Clear all cached results"""
        for f in self.cache_dir.glob("*.json"):
            f.unlink()
        self.index = {}
        logger.info("[Cache] Cleared all cached results")

