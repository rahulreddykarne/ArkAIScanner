#!/usr/bin/env python3
"""
Optional Scanner Integrations
Progpilot, WPGarlic, RIPS integration
"""

import subprocess
import json
import sys
from pathlib import Path
from typing import List, Dict, Any, Optional
import logging

logger = logging.getLogger(__name__)


class ProgpilotScanner:
    """Progpilot PHP taint analysis integration"""
    
    def __init__(self):
        self.executable_path = None
        self.available = self._check_availability()
        if self.available:
            logger.info(f"[Progpilot] Scanner available at: {self.executable_path}")
        else:
            logger.debug("[Progpilot] Not installed - install with: composer global require designsecurity/progpilot")
    
    def _check_availability(self) -> bool:
        """Check for progpilot with fallback path detection"""
        # Build list of paths to try
        paths_to_try = []
        
        if sys.platform == 'win32':
            paths_to_try = [
                'progpilot.bat',
                Path.home() / 'AppData' / 'Roaming' / 'Composer' / 'vendor' / 'bin' / 'progpilot.bat',
                Path(r'C:\ProgramData\ComposerSetup\bin\progpilot.bat'),
            ]
        else:
            paths_to_try = [
                'progpilot',
                '/usr/local/bin/progpilot',
                Path.home() / '.composer' / 'vendor' / 'bin' / 'progpilot',
                Path.home() / '.config' / 'composer' / 'vendor' / 'bin' / 'progpilot',
                '/usr/bin/progpilot',
                '/opt/composer/vendor/bin/progpilot'
            ]
        
        for path in paths_to_try:
            try:
                result = subprocess.run([str(path), '--version'], capture_output=True, timeout=5)
                if result.returncode == 0:
                    self.executable_path = str(path)
                    return True
            except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
                continue
        
        return False
    
    def scan(self, plugin_path: Path) -> List[Dict[str, Any]]:
        """Run Progpilot taint analysis"""
        if not self.available:
            return []
        
        findings = []
        
        try:
            cmd = [self.executable_path, str(plugin_path)]
            logger.debug(f"[Progpilot] Running: {' '.join(cmd)}")
            result = subprocess.run(cmd, capture_output=True, text=True,
                                  encoding='utf-8', errors='ignore', timeout=3600)
            
            # Log any stderr for debugging
            if result.stderr and result.returncode != 0:
                logger.debug(f"[Progpilot] Stderr: {result.stderr[:500]}")
            
            if result.stdout:
                # Try to parse JSON output
                try:
                    data = json.loads(result.stdout)
                    for vuln in data.get('results', []):
                        findings.append({
                            'type': vuln.get('vuln_name', 'Unknown'),
                            'file': vuln.get('source_file', ''),
                            'line': vuln.get('source_line', ''),
                            'code': vuln.get('source_code', ''),
                            'severity': 'HIGH',
                            'tool': 'progpilot',
                            'confidence': 'HIGH',
                            'sink': vuln.get('sink_name', ''),
                            'taint_source': vuln.get('taint_source', '')
                        })
                except json.JSONDecodeError:
                    # Parse text output
                    for line in result.stdout.split("\n"):
                        if "vulnerability" in line.lower() or "warning" in line.lower():
                            findings.append({
                                'type': 'Progpilot Finding',
                                'code': line.strip(),
                                'severity': 'MEDIUM',
                                'tool': 'progpilot',
                                'confidence': 'MEDIUM'
                            })
            
            logger.info(f"[Progpilot] Found {len(findings)} findings in {plugin_path.name}")
        
        except subprocess.TimeoutExpired:
            logger.warning(f"[Progpilot] Timeout for {plugin_path.name}")
        except Exception as e:
            logger.debug(f"[Progpilot] Error: {e}")
        
        return findings


class WPGarlicScanner:
    """WPGarlic dynamic fuzzing integration"""
    
    def __init__(self, wpgarlic_path: Optional[Path] = None):
        if wpgarlic_path:
            self.wpgarlic_path = Path(wpgarlic_path)
        else:
            # Try common locations
            possible_paths = [
                Path(__file__).parent.parent.parent / 'wpgarlic',
                Path.home() / 'wpgarlic',
                Path.home() / 'Downloads' / 'wpgarlic',
            ]
            self.wpgarlic_path = None
            for p in possible_paths:
                if p.exists():
                    self.wpgarlic_path = p
                    break
        
        self.available = self._check_availability()
        
        if self.available:
            logger.info(f"[WPGarlic] Scanner available at {self.wpgarlic_path}")
        else:
            logger.debug("[WPGarlic] Not found - clone from: https://github.com/kazet/wpgarlic")
    
    def _check_availability(self) -> bool:
        if not self.wpgarlic_path:
            return False
        
        fuzz_binary = self.wpgarlic_path / "bin" / "fuzz_object"
        return fuzz_binary.exists() or (self.wpgarlic_path / "fuzz_object.py").exists()
    
    def scan(self, plugin_path: Path) -> List[Dict[str, Any]]:
        """Run WPGarlic fuzzing"""
        if not self.available:
            return []
        
        findings = []
        
        try:
            fuzz_script = self.wpgarlic_path / "fuzz_object.py"
            
            if fuzz_script.exists():
                cmd = [sys.executable, str(fuzz_script), "plugin", str(plugin_path)]
            else:
                fuzz_binary = self.wpgarlic_path / "bin" / "fuzz_object"
                cmd = [str(fuzz_binary), "plugin", str(plugin_path)]
            
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=600,
                cwd=str(self.wpgarlic_path)
            )
            
            # Parse results from output directory
            results_dir = self.wpgarlic_path / "data" / "object_fuzz_results"
            if results_dir.exists():
                for result_file in results_dir.glob("*.json"):
                    try:
                        with open(result_file, encoding='utf-8') as f:  # BUG-23 FIX
                            data = json.load(f)
                            if plugin_path.name in str(result_file):
                                findings.append({
                                    'type': 'WPGarlic Fuzzing Finding',
                                    'data': data,
                                    'severity': 'HIGH',
                                    'tool': 'wpgarlic',
                                    'confidence': 'HIGH'
                                })
                    except (json.JSONDecodeError, IOError):
                        pass
            
            logger.info(f"[WPGarlic] Found {len(findings)} findings in {plugin_path.name}")
        
        except subprocess.TimeoutExpired:
            logger.warning(f"[WPGarlic] Timeout for {plugin_path.name}")
        except Exception as e:
            logger.debug(f"[WPGarlic] Error: {e}")
        
        return findings


class RIPSIntegration:
    """RIPS web-based scanner integration (generates scan instructions)"""
    
    def __init__(self, rips_url: str = "http://localhost/rips/"):
        self.rips_url = rips_url
    
    def generate_scan_config(self, plugin_path: Path) -> Dict[str, Any]:
        """Generate RIPS scan configuration"""
        return {
            'plugin': plugin_path.name,
            'path': str(plugin_path.absolute()),
            'scan_url': self.rips_url,
            'instructions': f'''
RIPS Scan Instructions for {plugin_path.name}:
1. Open RIPS at {self.rips_url}
2. Set scan path to: {plugin_path.absolute()}
3. Select "PHP" as language
4. Enable all vulnerability checks
5. Run the scan and export results
'''
        }


class OptionalScannerManager:
    """Manage all optional scanners"""
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        
        self.progpilot = ProgpilotScanner()
        self.wpgarlic = WPGarlicScanner(
            self.config.get('wpgarlic_path')
        )
        self.rips = RIPSIntegration(
            self.config.get('rips_url', 'http://localhost/rips/')
        )
    
    def get_available_scanners(self) -> List[str]:
        """Get list of available optional scanners"""
        available = []
        if self.progpilot.available:
            available.append('progpilot')
        if self.wpgarlic.available:
            available.append('wpgarlic')
        available.append('rips')  # RIPS always available (just generates instructions)
        return available
    
    def scan_all(self, plugin_path: Path) -> Dict[str, List[Dict[str, Any]]]:
        """Run all available optional scanners"""
        results = {
            'progpilot': [],
            'wpgarlic': [],
            'rips': []
        }
        
        if self.progpilot.available:
            results['progpilot'] = self.progpilot.scan(plugin_path)
        
        if self.wpgarlic.available:
            results['wpgarlic'] = self.wpgarlic.scan(plugin_path)
        
        results['rips'] = [self.rips.generate_scan_config(plugin_path)]
        
        return results

