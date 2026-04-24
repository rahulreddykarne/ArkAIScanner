#!/usr/bin/env python3
"""
SQLite Database Storage
Persistent storage for scan results, findings, and statistics
"""

import sqlite3
import json
from pathlib import Path
from typing import List, Dict, Any, Optional, Tuple
from datetime import datetime
from contextlib import contextmanager
import logging

logger = logging.getLogger(__name__)


class ScanDatabase:
    """SQLite database for storing scan results"""
    
    SCHEMA_VERSION = 3  # Updated for 4-stage ensemble pipeline
    
    def __init__(self, db_path: str = "output/wpscanner.db"):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_database()
        logger.info(f"[Database] Initialized: {self.db_path}")
    
    @contextmanager
    def _get_connection(self):
        """Context manager for database connections"""
        conn = sqlite3.connect(self.db_path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        except Exception as e:
            conn.rollback()
            raise e
        finally:
            conn.close()
    
    def _init_database(self) -> None:
        """Initialize database schema"""
        
        with self._get_connection() as conn:
            cursor = conn.cursor()
            
            # Schema version tracking
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS schema_version (
                    version INTEGER PRIMARY KEY
                )
            ''')
            
            # Scans table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    started_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    completed_at TIMESTAMP,
                    status TEXT DEFAULT 'running',
                    plugins_scanned INTEGER DEFAULT 0,
                    total_findings INTEGER DEFAULT 0,
                    verified_findings INTEGER DEFAULT 0,
                    false_positives INTEGER DEFAULT 0,
                    cve_candidates INTEGER DEFAULT 0,
                    config_json TEXT,
                    notes TEXT
                )
            ''')
            
            # Plugins table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS plugins (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT UNIQUE,
                    version TEXT,
                    author TEXT,
                    description TEXT,
                    content_hash TEXT,
                    first_scanned TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    last_scanned TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    total_scans INTEGER DEFAULT 1,
                    total_findings INTEGER DEFAULT 0
                )
            ''')
            
            # Findings table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id INTEGER,
                    plugin_id INTEGER,
                    plugin_name TEXT,
                    finding_hash TEXT UNIQUE,
                    type TEXT,
                    severity TEXT,
                    tool TEXT,
                    file TEXT,
                    line INTEGER,
                    code TEXT,
                    confidence TEXT,
                    cwe_id TEXT,
                    cvss_score REAL,
                    cvss_vector TEXT,
                    priority_score REAL,
                    llm_verdict TEXT,
                    llm_confidence INTEGER,
                    llm_reasoning TEXT,
                    llm1_verdict TEXT,
                    llm1_confidence INTEGER,
                    llm1_reasoning TEXT,
                    llm2_verdict TEXT,
                    llm2_confidence INTEGER,
                    llm2_reasoning TEXT,
                    stage3_verdict TEXT,
                    stage3_confidence INTEGER,
                    stage3_reasoning TEXT,
                    stage4_verdict TEXT,
                    stage4_confidence INTEGER,
                    stage4_reasoning TEXT,
                    llm_final TEXT,
                    is_cve_candidate BOOLEAN DEFAULT 0,
                    is_false_positive BOOLEAN DEFAULT 0,
                    remediation TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (scan_id) REFERENCES scans(id),
                    FOREIGN KEY (plugin_id) REFERENCES plugins(id)
                )
            ''')
            
            # Stage results table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS stage_results (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id INTEGER,
                    stage_name TEXT,
                    stage_number INTEGER,
                    started_at TIMESTAMP,
                    completed_at TIMESTAMP,
                    findings_count INTEGER DEFAULT 0,
                    data_json TEXT,
                    FOREIGN KEY (scan_id) REFERENCES scans(id)
                )
            ''')
            
            # Exploits table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS exploits (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    finding_id INTEGER,
                    exploit_type TEXT,
                    exploit_code TEXT,
                    generated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (finding_id) REFERENCES findings(id)
                )
            ''')
            
            # Statistics table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS statistics (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    date DATE UNIQUE,
                    scans_count INTEGER DEFAULT 0,
                    plugins_scanned INTEGER DEFAULT 0,
                    findings_count INTEGER DEFAULT 0,
                    cve_candidates INTEGER DEFAULT 0,
                    false_positive_rate REAL
                )
            ''')
            
            # Rejected vulnerabilities table (4-stage pipeline)
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS rejected_vulnerabilities (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id INTEGER,
                    finding_hash TEXT,
                    plugin_name TEXT,
                    type TEXT,
                    severity TEXT,
                    file TEXT,
                    line INTEGER,
                    code TEXT,
                    rejection_stage INTEGER,
                    rejection_timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    stage1_verdict TEXT,
                    stage1_confidence INTEGER,
                    stage1_reasoning TEXT,
                    stage2_verdict TEXT,
                    stage2_confidence INTEGER,
                    stage2_reasoning TEXT,
                    stage3_verdict TEXT,
                    stage3_confidence INTEGER,
                    stage3_reasoning TEXT,
                    stage4_verdict TEXT,
                    stage4_confidence INTEGER,
                    stage4_reasoning TEXT,
                    final_verdict TEXT DEFAULT 'REJECTED',
                    FOREIGN KEY (scan_id) REFERENCES scans(id)
                )
            ''')
            
            # Create indexes
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_findings_plugin ON findings(plugin_name)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_findings_type ON findings(type)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_findings_cve ON findings(is_cve_candidate)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_stage_scan ON stage_results(scan_id)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_rejected_scan ON rejected_vulnerabilities(scan_id)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_rejected_stage ON rejected_vulnerabilities(rejection_stage)')
            
            # Check and run migrations
            cursor.execute('SELECT version FROM schema_version ORDER BY version DESC LIMIT 1')
            row = cursor.fetchone()
            current_version = row[0] if row else 0
            
            if current_version < 2:
                self._migrate_to_v2(cursor)
            if current_version < 3:
                self._migrate_to_v3(cursor)
            
            cursor.execute('INSERT OR REPLACE INTO schema_version (version) VALUES (?)', (self.SCHEMA_VERSION,))
    
    def _migrate_to_v2(self, cursor) -> None:
        """Migrate to v2 - dual-LLM support"""
        columns = [
            ('llm1_verdict', 'TEXT'), ('llm1_confidence', 'INTEGER'), ('llm1_reasoning', 'TEXT'),
            ('llm2_verdict', 'TEXT'), ('llm2_confidence', 'INTEGER'), ('llm2_reasoning', 'TEXT'),
            ('llm_final', 'TEXT')
        ]
        for col, typ in columns:
            try:
                cursor.execute(f'ALTER TABLE findings ADD COLUMN {col} {typ}')
            except sqlite3.OperationalError:
                # Column already exists - expected during re-migration
                pass
            except Exception as e:
                logger.warning(f"[Database] Failed to add column {col}: {e}")
        logger.info("[Database] Migration to v2 complete")
    
    def _migrate_to_v3(self, cursor) -> None:
        """Migrate to v3 - 4-stage ensemble support"""
        columns = [
            ('stage3_verdict', 'TEXT'), ('stage3_confidence', 'INTEGER'), ('stage3_reasoning', 'TEXT'),
            ('stage4_verdict', 'TEXT'), ('stage4_confidence', 'INTEGER'), ('stage4_reasoning', 'TEXT'),
            ('rejection_stage', 'INTEGER'), ('rejection_timestamp', 'TIMESTAMP')
        ]
        for col, typ in columns:
            try:
                cursor.execute(f'ALTER TABLE findings ADD COLUMN {col} {typ}')
            except sqlite3.OperationalError:
                # Column already exists - expected during re-migration
                pass
            except Exception as e:
                logger.warning(f"[Database] Failed to add column {col}: {e}")
        logger.info("[Database] Migration to v3 complete")
    
    # ==================== SCAN OPERATIONS ====================
    
    def start_scan(self, config: Dict[str, Any] = None) -> int:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('INSERT INTO scans (config_json) VALUES (?)', (json.dumps(config) if config else None,))
            scan_id = cursor.lastrowid
            logger.info(f"[Database] Started scan #{scan_id}")
            return scan_id
    
    def complete_scan(self, scan_id: int, stats: Dict[str, int]) -> None:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('''
                UPDATE scans SET completed_at = CURRENT_TIMESTAMP, status = 'completed',
                plugins_scanned = ?, total_findings = ?, verified_findings = ?, 
                false_positives = ?, cve_candidates = ? WHERE id = ?
            ''', (stats.get('plugins_scanned', 0), stats.get('total_findings', 0),
                  stats.get('verified_findings', 0), stats.get('false_positives', 0),
                  stats.get('cve_candidates', 0), scan_id))
            logger.info(f"[Database] Completed scan #{scan_id}")
    
    def get_scan(self, scan_id: int) -> Optional[Dict[str, Any]]:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('SELECT * FROM scans WHERE id = ?', (scan_id,))
            row = cursor.fetchone()
            return dict(row) if row else None
    
    def get_recent_scans(self, limit: int = 10) -> List[Dict[str, Any]]:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('SELECT * FROM scans ORDER BY started_at DESC LIMIT ?', (limit,))
            return [dict(row) for row in cursor.fetchall()]
    
    # ==================== PLUGIN OPERATIONS ====================
    
    def upsert_plugin(self, plugin_data: Dict[str, Any]) -> int:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('SELECT id FROM plugins WHERE name = ?', (plugin_data.get('name'),))
            existing = cursor.fetchone()
            if existing:
                cursor.execute('''
                    UPDATE plugins SET version = ?, author = ?, content_hash = ?,
                    last_scanned = CURRENT_TIMESTAMP, total_scans = total_scans + 1 WHERE name = ?
                ''', (plugin_data.get('version'), plugin_data.get('author'),
                      plugin_data.get('content_hash'), plugin_data.get('name')))
                return existing[0]
            else:
                cursor.execute('''
                    INSERT INTO plugins (name, version, author, description, content_hash)
                    VALUES (?, ?, ?, ?, ?)
                ''', (plugin_data.get('name'), plugin_data.get('version'), plugin_data.get('author'),
                      plugin_data.get('description'), plugin_data.get('content_hash')))
                return cursor.lastrowid
    
    def get_plugin(self, name: str) -> Optional[Dict[str, Any]]:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('SELECT * FROM plugins WHERE name = ?', (name,))
            row = cursor.fetchone()
            return dict(row) if row else None
    
    # ==================== FINDING OPERATIONS ====================
    
    def _generate_finding_hash(self, finding: Dict[str, Any]) -> str:
        import hashlib
        code = str(finding.get('code', '') or '')[:100]
        key = f"{finding.get('plugin', '')}{finding.get('type', '')}{finding.get('file', '')}{finding.get('line', '')}{code}"
        return hashlib.sha256(key.encode()).hexdigest()[:32]
    
    def save_finding(self, scan_id: int, finding: Dict[str, Any]) -> Optional[int]:
        finding_hash = self._generate_finding_hash(finding)
        with self._get_connection() as conn:
            cursor = conn.cursor()
            try:
                llm_reasoning = None
                if isinstance(finding.get('llm_analysis'), dict):
                    llm_reasoning = finding.get('llm_analysis', {}).get('reasoning', '')[:2000]
                    
                cursor.execute('''
                    INSERT INTO findings (scan_id, plugin_name, finding_hash, type, severity, tool,
                    file, line, code, confidence, cwe_id, cvss_score, cvss_vector, priority_score,
                    llm_verdict, llm_confidence, llm_reasoning, is_cve_candidate, is_false_positive, remediation)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ''', (scan_id, finding.get('plugin'), finding_hash, finding.get('type'),
                      finding.get('severity_category', finding.get('severity')), finding.get('tool'),
                      finding.get('file'), finding.get('line'),
                      str(finding.get('code', ''))[:2000] if finding.get('code') else '',
                      finding.get('confidence'), finding.get('cwe_id'), finding.get('cvss_score'),
                      finding.get('cvss_vector'), finding.get('priority_score'), finding.get('llm_verdict'),
                      finding.get('llm_confidence'), llm_reasoning,
                      1 if finding.get('is_cve_candidate') else 0,
                      1 if finding.get('llm_verdict') == 'FALSE_POSITIVE' else 0,
                      str(finding.get('remediation', ''))[:2000] if finding.get('remediation') else ''))
                return cursor.lastrowid
            except sqlite3.IntegrityError:
                return None
    
    def save_findings_batch(self, scan_id: int, findings: List[Dict[str, Any]]) -> int:
        """Save findings batch with full 4-stage pipeline support"""
        if not findings:
            return 0
        count = 0
        with self._get_connection() as conn:
            cursor = conn.cursor()
            for finding in findings:
                finding_hash = self._generate_finding_hash(finding)
                
                # Extract reasoning from analysis dicts safely
                def get_reasoning(key):
                    analysis = finding.get(key)
                    if isinstance(analysis, dict):
                        return str(analysis.get('reasoning', ''))[:2000]
                    return None
                
                llm_reasoning = get_reasoning('llm_analysis')
                llm1_reasoning = get_reasoning('llm1_analysis') or get_reasoning('stage1_analysis')
                llm2_reasoning = get_reasoning('llm2_analysis') or get_reasoning('stage2_analysis')
                stage3_reasoning = get_reasoning('stage3_analysis')
                stage4_reasoning = get_reasoning('stage4_analysis')
                
                # Map stage fields to legacy names for backward compatibility
                llm1_verdict = finding.get('llm1_verdict') or finding.get('stage1_final_verdict')
                llm1_confidence = finding.get('llm1_confidence') or finding.get('stage1_confidence')
                llm2_verdict = finding.get('llm2_verdict') or finding.get('stage2_final_verdict')
                llm2_confidence = finding.get('llm2_confidence') or finding.get('stage2_confidence')
                
                try:
                    cursor.execute('''
                        INSERT INTO findings (scan_id, plugin_name, finding_hash, type, severity, tool,
                        file, line, code, confidence, cwe_id, cvss_score, cvss_vector, priority_score,
                        llm_verdict, llm_confidence, llm_reasoning, 
                        llm1_verdict, llm1_confidence, llm1_reasoning,
                        llm2_verdict, llm2_confidence, llm2_reasoning,
                        stage3_verdict, stage3_confidence, stage3_reasoning,
                        stage4_verdict, stage4_confidence, stage4_reasoning,
                        llm_final, is_cve_candidate, is_false_positive, remediation)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ''', (scan_id, finding.get('plugin'), finding_hash, finding.get('type'),
                          finding.get('severity_category', finding.get('severity')), finding.get('tool'),
                          finding.get('file'), finding.get('line'),
                          str(finding.get('code', ''))[:2000] if finding.get('code') else '',
                          finding.get('confidence'), finding.get('cwe_id'), finding.get('cvss_score'),
                          finding.get('cvss_vector'), finding.get('priority_score'),
                          finding.get('llm_verdict'), finding.get('llm_confidence'), llm_reasoning,
                          llm1_verdict, llm1_confidence, llm1_reasoning,
                          llm2_verdict, llm2_confidence, llm2_reasoning,
                          finding.get('stage3_final_verdict'), finding.get('stage3_confidence'), stage3_reasoning,
                          finding.get('stage4_final_verdict'), finding.get('stage4_confidence'), stage4_reasoning,
                          finding.get('llm_final'),
                          1 if finding.get('is_cve_candidate') else 0,
                          1 if finding.get('llm_final') == 'NO' else 0,
                          str(finding.get('remediation', ''))[:2000] if finding.get('remediation') else ''))
                    count += 1
                except sqlite3.IntegrityError:
                    pass
                except sqlite3.OperationalError as e:
                    # Handle case where database doesn't have all columns yet
                    logger.warning(f"[Database] Column mismatch, using legacy insert: {e}")
                    try:
                        # Fallback to simpler insert
                        cursor.execute('''
                            INSERT INTO findings (scan_id, plugin_name, finding_hash, type, severity, tool,
                            file, line, code, confidence, cwe_id, cvss_score, cvss_vector, priority_score,
                            llm_verdict, llm_confidence, llm_reasoning, is_cve_candidate, is_false_positive, remediation)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ''', (scan_id, finding.get('plugin'), finding_hash, finding.get('type'),
                              finding.get('severity_category', finding.get('severity')), finding.get('tool'),
                              finding.get('file'), finding.get('line'),
                              str(finding.get('code', ''))[:2000] if finding.get('code') else '',
                              finding.get('confidence'), finding.get('cwe_id'), finding.get('cvss_score'),
                              finding.get('cvss_vector'), finding.get('priority_score'),
                              finding.get('llm_verdict'), finding.get('llm_confidence'), llm_reasoning,
                              1 if finding.get('is_cve_candidate') else 0,
                              1 if finding.get('llm_final') == 'NO' else 0,
                              str(finding.get('remediation', ''))[:2000] if finding.get('remediation') else ''))
                        count += 1
                    except sqlite3.IntegrityError:
                        pass
        logger.info(f"[Database] Saved {count}/{len(findings)} findings")
        return count
    
    def get_findings(self, scan_id: int = None, plugin_name: str = None, severity: str = None,
                     is_cve_candidate: bool = None, limit: int = None) -> List[Dict[str, Any]]:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            query = 'SELECT * FROM findings WHERE 1=1'
            params = []
            if scan_id: query += ' AND scan_id = ?'; params.append(scan_id)
            if plugin_name: query += ' AND plugin_name = ?'; params.append(plugin_name)
            if severity: query += ' AND severity = ?'; params.append(severity)
            if is_cve_candidate is not None: query += ' AND is_cve_candidate = ?'; params.append(1 if is_cve_candidate else 0)
            query += ' ORDER BY priority_score DESC'
            if limit: query += f' LIMIT {limit}'
            cursor.execute(query, params)
            return [dict(row) for row in cursor.fetchall()]
    
    # ==================== REJECTED VULNERABILITIES ====================
    
    def save_rejected_finding(self, scan_id: int, finding: Dict[str, Any]) -> Optional[int]:
        """Save a rejected vulnerability with full stage history"""
        finding_hash = self._generate_finding_hash(finding)
        with self._get_connection() as conn:
            cursor = conn.cursor()
            try:
                cursor.execute('''
                    INSERT INTO rejected_vulnerabilities (
                        scan_id, finding_hash, plugin_name, type, severity, file, line, code,
                        rejection_stage, stage1_verdict, stage1_confidence, stage1_reasoning,
                        stage2_verdict, stage2_confidence, stage2_reasoning,
                        stage3_verdict, stage3_confidence, stage3_reasoning,
                        stage4_verdict, stage4_confidence, stage4_reasoning
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ''', (
                    scan_id, finding_hash, finding.get('plugin'), finding.get('type'),
                    finding.get('severity'), finding.get('file'), finding.get('line'),
                    str(finding.get('code', ''))[:2000],
                    finding.get('rejection_stage'),
                    finding.get('stage1_verdict'), finding.get('stage1_confidence'),
                    finding.get('stage1_reasoning', '')[:2000] if finding.get('stage1_reasoning') else None,
                    finding.get('stage2_verdict'), finding.get('stage2_confidence'),
                    finding.get('stage2_reasoning', '')[:2000] if finding.get('stage2_reasoning') else None,
                    finding.get('stage3_verdict'), finding.get('stage3_confidence'),
                    finding.get('stage3_reasoning', '')[:2000] if finding.get('stage3_reasoning') else None,
                    finding.get('stage4_verdict'), finding.get('stage4_confidence'),
                    finding.get('stage4_reasoning', '')[:2000] if finding.get('stage4_reasoning') else None
                ))
                return cursor.lastrowid
            except sqlite3.IntegrityError:
                return None
    
    def save_rejected_findings_batch(self, scan_id: int, findings: List[Dict[str, Any]]) -> int:
        """Save multiple rejected findings"""
        count = 0
        for finding in findings:
            if self.save_rejected_finding(scan_id, finding):
                count += 1
        logger.info(f"[Database] Saved {count} rejected findings")
        return count
    
    def get_rejected_findings(self, scan_id: int = None, rejection_stage: int = None) -> List[Dict[str, Any]]:
        """Get rejected vulnerabilities"""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            query = 'SELECT * FROM rejected_vulnerabilities WHERE 1=1'
            params = []
            if scan_id: query += ' AND scan_id = ?'; params.append(scan_id)
            if rejection_stage: query += ' AND rejection_stage = ?'; params.append(rejection_stage)
            query += ' ORDER BY rejection_stage, id'
            cursor.execute(query, params)
            return [dict(row) for row in cursor.fetchall()]
    
    def get_rejection_statistics(self, scan_id: int = None) -> Dict[str, Any]:
        """Get rejection statistics by stage"""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            query = 'SELECT rejection_stage, COUNT(*) as count FROM rejected_vulnerabilities'
            params = []
            if scan_id:
                query += ' WHERE scan_id = ?'
                params.append(scan_id)
            query += ' GROUP BY rejection_stage ORDER BY rejection_stage'
            cursor.execute(query, params)
            
            stats = {'stage1': 0, 'stage2': 0, 'stage3': 0, 'stage4': 0, 'total': 0}
            for row in cursor.fetchall():
                stage = row['rejection_stage']
                count = row['count']
                if stage:
                    stats[f'stage{stage}'] = count
                    stats['total'] += count
            return stats
    
    # ==================== STAGE RESULTS ====================
    
    def save_stage_result(self, scan_id: int, stage_name: str, stage_number: int,
                          findings_count: int, data: Dict = None) -> int:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('''
                INSERT INTO stage_results (scan_id, stage_name, stage_number, started_at, findings_count, data_json)
                VALUES (?, ?, ?, CURRENT_TIMESTAMP, ?, ?)
            ''', (scan_id, stage_name, stage_number, findings_count, json.dumps(data) if data else None))
            return cursor.lastrowid
    
    def complete_stage_result(self, result_id: int) -> None:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('UPDATE stage_results SET completed_at = CURRENT_TIMESTAMP WHERE id = ?', (result_id,))
    
    def get_stage_results(self, scan_id: int) -> List[Dict[str, Any]]:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('SELECT * FROM stage_results WHERE scan_id = ? ORDER BY stage_number', (scan_id,))
            return [dict(row) for row in cursor.fetchall()]
    
    # ==================== STATISTICS ====================
    
    def update_daily_statistics(self) -> None:
        today = datetime.now().strftime('%Y-%m-%d')
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('SELECT COUNT(*) FROM scans WHERE DATE(started_at) = ?', (today,))
            scans = cursor.fetchone()[0]
            cursor.execute('SELECT COUNT(DISTINCT plugin_name) FROM findings WHERE DATE(created_at) = ?', (today,))
            plugins = cursor.fetchone()[0]
            cursor.execute('SELECT COUNT(*) FROM findings WHERE DATE(created_at) = ?', (today,))
            findings = cursor.fetchone()[0]
            cursor.execute('SELECT COUNT(*) FROM findings WHERE DATE(created_at) = ? AND is_cve_candidate = 1', (today,))
            cves = cursor.fetchone()[0]
            
            cursor.execute('''
                INSERT OR REPLACE INTO statistics (date, scans_count, plugins_scanned, findings_count, cve_candidates)
                VALUES (?, ?, ?, ?, ?)
            ''', (today, scans, plugins, findings, cves))
    
    def get_statistics(self, days: int = 30) -> Dict[str, Any]:
        """Get aggregated statistics summary"""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            
            # Get total counts
            cursor.execute('SELECT COUNT(*) FROM scans')
            total_scans = cursor.fetchone()[0]
            
            cursor.execute('SELECT COUNT(*) FROM findings')
            total_findings = cursor.fetchone()[0]
            
            cursor.execute('SELECT COUNT(*) FROM findings WHERE is_cve_candidate = 1')
            cve_candidates = cursor.fetchone()[0]
            
            cursor.execute('SELECT COUNT(*) FROM findings WHERE is_false_positive = 1')
            false_positives = cursor.fetchone()[0]
            
            cursor.execute('SELECT COUNT(DISTINCT plugin_name) FROM findings')
            plugins_scanned = cursor.fetchone()[0]
            
            return {
                'total_scans': total_scans,
                'total_findings': total_findings,
                'cve_candidates': cve_candidates,
                'false_positives': false_positives,
                'plugins_scanned': plugins_scanned
            }
    
    def get_statistics_history(self, days: int = 30) -> List[Dict[str, Any]]:
        """Get daily statistics history (original behavior)"""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('''
                SELECT * FROM statistics ORDER BY date DESC LIMIT ?
            ''', (days,))
            return [dict(row) for row in cursor.fetchall()]
