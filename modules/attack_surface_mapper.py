#!/usr/bin/env python3
"""
Attack Surface Mapper
Maps all entry points into the WordPress plugin, including AJAX actions,
REST API routes, admin_post hooks, and shortcodes.
"""

import logging
import re
from pathlib import Path
from typing import Dict, List, Any, Optional

logger = logging.getLogger(__name__)

class AttackSurfaceMapper:
    """
    Maps the attack surface of a WordPress plugin.
    Identifies all external entry points where user input can enter the application.
    """
    
    def __init__(self, max_workers: int = 4):
        self.max_workers = max_workers
        
    def map_plugin_surface(self, plugin_path: Path) -> Dict[str, Any]:
        """
        Map attack surface of the plugin.
        """
        surface = {
            'entry_points': [],
            'critical_functions': [],
            'exploit_chains': []
        }
        
        files_to_scan = []
        if plugin_path.is_file():
            files_to_scan = [plugin_path]
        else:
            files_to_scan = plugin_path.rglob("*.php")
            
        for php_file in files_to_scan:
            if any(skip in str(php_file) for skip in ['vendor', 'test', 'node_modules']):
                continue
                
            try:
                content = php_file.read_text(errors='ignore')
                
                # Map entry points
                surface['entry_points'].extend(self._find_ajax_actions(content, php_file))
                surface['entry_points'].extend(self._find_rest_routes(content, php_file))
                surface['entry_points'].extend(self._find_admin_post_actions(content, php_file))
                surface['entry_points'].extend(self._find_shortcodes(content, php_file))
                surface['entry_points'].extend(self._find_public_query_vars(content, php_file))
                surface['entry_points'].extend(self._find_admin_pages(content, php_file))
                surface['entry_points'].extend(self._find_widgets(content, php_file))
                surface['entry_points'].extend(self._find_blocks(content, php_file))
                
                # Map critical functions (simplified)
                surface['critical_functions'].extend(self._find_critical_functions(content, php_file))
                
            except Exception as e:
                logger.debug(f"[AttackMapper] Error analyzing {php_file.name}: {e}")
                
        return surface

    def _find_ajax_actions(self, content: str, file_path: Path) -> List[Dict[str, Any]]:
        """Find wp_ajax_ and wp_ajax_nopriv_ hooks"""
        entry_points = []
        lines = content.splitlines()
        
        # Pattern: add_action('wp_ajax_action_name', 'callback')
        # Group 1: priv/nopriv (optional), Group 2: action name, Group 3: callback
        pattern = re.compile(r"add_action\s*\(\s*['\"]wp_ajax(_nopriv)?_([^'\"]+)['\"]\s*,\s*(?:array\s*\(\s*[^,]+,\s*)?['\"]([^'\"]+)['\"]")
        
        for i, line in enumerate(lines):
            match = pattern.search(line)
            if match:
                is_nopriv = match.group(1) == '_nopriv'
                action_name = match.group(2)
                callback = match.group(3)
                
                entry_points.append({
                    'type': 'AJAX Action',
                    'name': action_name,
                    'file': str(file_path),
                    'line': i + 1,
                    'callback': callback,
                    'public': is_nopriv, # nopriv means accessible to unauthenticated users
                    'risk_level': 'HIGH' if is_nopriv else 'MEDIUM',
                    'url_example': f"admin-ajax.php?action={action_name}",
                    'has_nonce_check': 'check_ajax_referer' in content or 'verify_nonce' in content, # Heuristic
                    'has_capability_check': 'current_user_can' in content
                })
        return entry_points

    def _find_rest_routes(self, content: str, file_path: Path) -> List[Dict[str, Any]]:
        """Find register_rest_route calls"""
        entry_points = []
        lines = content.splitlines()
        
        # Pattern: register_rest_route('namespace', 'route', ...)
        pattern = re.compile(r"register_rest_route\s*\(\s*['\"]([^'\"]+)['\"]\s*,\s*['\"]([^'\"]+)['\"]")
        
        for i, line in enumerate(lines):
            match = pattern.search(line)
            if match:
                namespace = match.group(1)
                route = match.group(2)
                
                entry_points.append({
                    'type': 'REST Route',
                    'name': f"{namespace}/{route}",
                    'file': str(file_path),
                    'line': i + 1,
                    'callback': 'Unknown (Closure/Array)',
                    'public': True, # REST API is public by default unless permission_callback is set
                    'risk_level': 'HIGH',
                    'url_example': f"/wp-json/{namespace}/{route}",
                    'has_nonce_check': True, # WP REST API handles nonces
                    'has_capability_check': 'permission_callback' in line or 'current_user_can' in content
                })
        return entry_points

    def _find_admin_post_actions(self, content: str, file_path: Path) -> List[Dict[str, Any]]:
        """Find admin_post_ hooks"""
        entry_points = []
        lines = content.splitlines()
        
        pattern = re.compile(r"add_action\s*\(\s*['\"]admin_post(_nopriv)?_([^'\"]+)['\"]\s*,\s*['\"]([^'\"]+)['\"]")
        
        for i, line in enumerate(lines):
            match = pattern.search(line)
            if match:
                is_nopriv = match.group(1) == '_nopriv'
                action_name = match.group(2)
                callback = match.group(3)
                
                entry_points.append({
                    'type': 'Admin Post Action',
                    'name': action_name,
                    'file': str(file_path),
                    'line': i + 1,
                    'callback': callback,
                    'public': is_nopriv,
                    'risk_level': 'HIGH' if is_nopriv else 'MEDIUM',
                    'url_example': f"admin-post.php?action={action_name}",
                    'has_nonce_check': 'check_admin_referer' in content or 'verify_nonce' in content,
                    'has_capability_check': 'current_user_can' in content
                })
        return entry_points

    def _find_shortcodes(self, content: str, file_path: Path) -> List[Dict[str, Any]]:
        """Find add_shortcode calls"""
        entry_points = []
        lines = content.splitlines()
        
        pattern = re.compile(r"add_shortcode\s*\(\s*['\"]([^'\"]+)['\"]\s*,\s*['\"]([^'\"]+)['\"]")
        
        for i, line in enumerate(lines):
            match = pattern.search(line)
            if match:
                tag = match.group(1)
                callback = match.group(2)
                
                entry_points.append({
                    'type': 'Shortcode',
                    'name': tag,
                    'file': str(file_path),
                    'line': i + 1,
                    'callback': callback,
                    'public': True, # Shortcodes are generally public
                    'risk_level': 'MEDIUM',
                    'url_example': f"[{tag}]",
                    'has_nonce_check': False, # Shortcodes rarely use nonces
                    'has_capability_check': False
                })
        return entry_points

    def _find_admin_pages(self, content: str, file_path: Path) -> List[Dict[str, Any]]:
        """Find add_menu_page and add_submenu_page calls"""
        entry_points = []
        lines = content.splitlines()
        
        pattern = re.compile(r"(add_menu_page|add_submenu_page|add_options_page|add_management_page)\s*\(")
        
        for i, line in enumerate(lines):
            match = pattern.search(line)
            if match:
                func_name = match.group(1)
                entry_points.append({
                    'type': 'Admin Page',
                    'name': func_name,
                    'file': str(file_path),
                    'line': i + 1,
                    'callback': 'Unknown',
                    'public': False, # Admin only
                    'risk_level': 'LOW',
                    'url_example': "wp-admin/admin.php?page=...",
                    'has_nonce_check': False,
                    'has_capability_check': True # Usually checked by WP
                })
        return entry_points

    def _find_widgets(self, content: str, file_path: Path) -> List[Dict[str, Any]]:
        """Find WP_Widget implementations"""
        entry_points = []
        lines = content.splitlines()
        
        if "extends WP_Widget" in content:
            entry_points.append({
                'type': 'Widget',
                'name': 'Custom Widget',
                'file': str(file_path),
                'line': 0,
                'callback': 'widget()',
                'public': True,
                'risk_level': 'MEDIUM',
                'url_example': "Appearance -> Widgets",
                'has_nonce_check': False,
                'has_capability_check': False
            })
        return entry_points

    def _find_blocks(self, content: str, file_path: Path) -> List[Dict[str, Any]]:
        """Find register_block_type calls"""
        entry_points = []
        lines = content.splitlines()
        
        if "register_block_type" in content:
            entry_points.append({
                'type': 'Gutenberg Block',
                'name': 'Custom Block',
                'file': str(file_path),
                'line': 0,
                'callback': 'render_callback',
                'public': True,
                'risk_level': 'LOW',
                'url_example': "Post Editor",
                'has_nonce_check': False,
                'has_capability_check': False
            })
        return entry_points

    def _find_public_query_vars(self, content: str, file_path: Path) -> List[Dict[str, Any]]:
        """Find custom query vars added via filters"""
        entry_points = []
        # Simplified: just look for 'query_vars' filter
        if "add_filter" in content and "'query_vars'" in content:
             entry_points.append({
                    'type': 'Query Vars',
                    'name': 'Custom Query Vars',
                    'file': str(file_path),
                    'line': 0,
                    'callback': 'Filter',
                    'public': True,
                    'risk_level': 'LOW',
                    'url_example': "?custom_var=value",
                    'has_nonce_check': False,
                    'has_capability_check': False
                })
        return entry_points

    def _find_critical_functions(self, content: str, file_path: Path) -> List[Dict[str, Any]]:
        """Find definitions of critical functions (e.g. file operations, DB writes)"""
        # Placeholder for more advanced analysis
        return []
