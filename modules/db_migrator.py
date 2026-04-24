"""
Database Migration Helper for WPScanner
Handles schema versioning and migrations

LOW-004 FIX: Basic migration framework
"""

import sqlite3
import logging
from pathlib import Path
from typing import List, Tuple
from datetime import datetime

logger = logging.getLogger(__name__)


class DatabaseMigrator:
    """Simple database migration manager"""
    
    def __init__(self, db_path: str):
        self.db_path = Path(db_path)
        self.conn = None
        
    def connect(self):
        """Connect to database"""
        self.conn = sqlite3.connect(self.db_path)
        self.conn.row_factory = sqlite3.Row
        
    def close(self):
        """Close connection"""
        if self.conn:
            self.conn.close()
            
    def get_schema_version(self) -> int:
        """Get current schema version"""
        try:
            cursor = self.conn.execute(
                "SELECT version FROM schema_version ORDER BY applied_at DESC LIMIT 1"
            )
            row = cursor.fetchone()
            return row[0] if row else 0
        except sqlite3.OperationalError:
            # Table doesn't exist yet
            return 0
    
    def create_migration_table(self):
        """Create migration tracking table"""
        self.conn.execute("""
            CREATE TABLE IF NOT EXISTS schema_version (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                version INTEGER NOT NULL,
                description TEXT,
                applied_at TEXT NOT NULL,
                applied_by TEXT
            )
        """)
        self.conn.commit()
        
    def record_migration(self, version: int, description: str):
        """Record a migration"""
        self.conn.execute("""
            INSERT INTO schema_version (version, description, applied_at, applied_by)
            VALUES (?, ?, ?, ?)
        """, (version, description, datetime.now().isoformat(), 'auto'))
        self.conn.commit()
        
    def apply_migration(self, version: int, description: str, sql: str):
        """Apply a migration"""
        logger.info(f"[Migration] Applying v{version}: {description}")
        
        try:
            # Execute migration SQL
            self.conn.executescript(sql)
            
            # Record migration
            self.record_migration(version, description)
            
            logger.info(f"[Migration] ✅ v{version} applied successfully")
            return True
            
        except Exception as e:
            logger.error(f"[Migration] ❌ v{version} failed: {e}")
            self.conn.rollback()
            return False
    
    def migrate(self):
        """Run all pending migrations"""
        self.connect()
        self.create_migration_table()
        
        current_version = self.get_schema_version()
        logger.info(f"[Migration] Current schema version: {current_version}")
        
        # Define migrations
        migrations = self.get_migrations()
        
        # Apply pending migrations
        applied = 0
        for version, description, sql in migrations:
            if version > current_version:
                if self.apply_migration(version, description, sql):
                    applied += 1
                else:
                    logger.error(f"[Migration] Stopped at v{version}")
                    break
        
        if applied > 0:
            logger.info(f"[Migration] Applied {applied} migration(s)")
        else:
            logger.info("[Migration] Database is up to date")
        
        self.close()
        
    def get_migrations(self) -> List[Tuple[int, str, str]]:
        """
        Define migrations as (version, description, sql)
        
        Add new migrations to the end of this list
        """
        return [
            (1, "Initial schema", """
                -- This migration is for documentation only
                -- Initial schema is created by database.py
                SELECT 1;
            """),
            
            (2, "Add severity_category index", """
                CREATE INDEX IF NOT EXISTS idx_findings_severity 
                ON findings(severity_category);
                
                CREATE INDEX IF NOT EXISTS idx_findings_priority 
                ON findings(priority_score);
            """),
            
            (3, "Add scan performance tracking", """
                ALTER TABLE scans 
                ADD COLUMN stage1_duration_seconds REAL DEFAULT 0;
                
                ALTER TABLE scans 
                ADD COLUMN stage2_duration_seconds REAL DEFAULT 0;
                
                ALTER TABLE scans 
                ADD COLUMN llm_duration_seconds REAL DEFAULT 0;
            """),
            
            # Add new migrations here with incrementing version numbers
        ]


def run_migrations(db_path: str):
    """Convenience function to run migrations"""
    migrator = DatabaseMigrator(db_path)
    migrator.migrate()


if __name__ == "__main__":
    # Run migrations on default database
    import sys
    db_path = sys.argv[1] if len(sys.argv) > 1 else "./output/wpscanner.db"
    
    logging.basicConfig(level=logging.INFO)
    run_migrations(db_path)
