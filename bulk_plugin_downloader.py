#!/usr/bin/env python3
"""
WordPress Plugin Bulk Downloader
Smart targeting for CVE hunting based on popularity, recency, and functionality
"""

import requests
import json
import zipfile
import io
from pathlib import Path
from typing import List, Dict, Any, Optional
from datetime import datetime, timedelta
import time
import argparse
import sys


class WordPressPluginDownloader:
    """
    Download WordPress plugins in bulk with smart filtering
    Targets high-value plugins for vulnerability research
    """
    
    def __init__(self, output_dir: str = "downloaded_plugins"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        
        self.api_base = "https://api.wordpress.org/plugins/info/1.2/"
        self.download_base = "https://downloads.wordpress.org/plugin/"
        
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) WPSecurityResearch/1.0'
        })
        
        self.downloaded_count = 0
        self.skipped_count = 0
        self.failed_count = 0
    
    def search_plugins(self, criteria: Dict[str, Any]) -> List[Dict]:
        """
        Search WordPress.org for plugins matching criteria
        
        Criteria options:
        - page: Page number (default 1)
        - per_page: Results per page (max 250)
        - browse: 'popular', 'new', 'updated', 'featured'
        - search: Search term
        - tag: Plugin tag (e.g., 'security', 'e-commerce')
        - author: Plugin author username
        """
        print(f"[SEARCH] Querying WordPress.org API...")
        
        # Default parameters
        params = {
            'action': 'query_plugins',
            'request[page]': criteria.get('page', 1),
            'request[per_page]': criteria.get('per_page', 100),
            'request[fields][versions]': True,
            'request[fields][downloaded]': True,
            'request[fields][active_installs]': True,
            'request[fields][last_updated]': True,
            'request[fields][author]': True,
            'request[fields][tags]': True,
        }
        
        # Add optional filters
        if 'browse' in criteria:
            params['request[browse]'] = criteria['browse']
        
        if 'search' in criteria:
            params['request[search]'] = criteria['search']
        
        if 'tag' in criteria:
            params['request[tag]'] = criteria['tag']
        
        if 'author' in criteria:
            params['request[author]'] = criteria['author']
        
        try:
            response = self.session.get(self.api_base, params=params, timeout=30)
            response.raise_for_status()
            
            data = response.json()
            plugins = data.get('plugins', [])
            
            print(f"[SEARCH] Found {len(plugins)} plugins (page {criteria.get('page', 1)})")
            return plugins
            
        except Exception as e:
            print(f"[ERROR] API request failed: {e}")
            return []
    
    def filter_by_install_count(self, plugins: List[Dict], min_installs: int = 1000, 
                               max_installs: Optional[int] = None) -> List[Dict]:
        """Filter plugins by active installation count"""
        filtered = []
        
        for plugin in plugins:
            installs = plugin.get('active_installs', 0)
            
            if installs >= min_installs:
                if max_installs is None or installs <= max_installs:
                    filtered.append(plugin)
        
        print(f"[FILTER] {len(filtered)}/{len(plugins)} plugins match active install criteria")
        return filtered
    
    def filter_by_download_count(self, plugins: List[Dict], min_downloads: int = 0,
                                max_downloads: Optional[int] = None) -> List[Dict]:
        """Filter plugins by total download count (lifetime downloads, NOT active installs)"""
        filtered = []
        
        for plugin in plugins:
            downloads = plugin.get('downloaded', 0)
            
            if downloads >= min_downloads:
                if max_downloads is None or downloads <= max_downloads:
                    filtered.append(plugin)
        
        print(f"[FILTER] {len(filtered)}/{len(plugins)} plugins match download count criteria")
        return filtered
    
    def filter_by_last_updated(self, plugins: List[Dict], days_ago: int = 365) -> List[Dict]:
        """Filter plugins updated within last N days"""
        filtered = []
        cutoff_date = datetime.now() - timedelta(days=days_ago)
        
        for plugin in plugins:
            last_updated_str = plugin.get('last_updated', '')
            
            try:
                # Parse date: "2024-01-15 3:45pm GMT"
                last_updated = datetime.strptime(last_updated_str.split()[0], '%Y-%m-%d')
                
                if last_updated >= cutoff_date:
                    filtered.append(plugin)
            except (ValueError, IndexError, AttributeError):
                # If parsing fails, include it anyway
                filtered.append(plugin)
        
        print(f"[FILTER] {len(filtered)}/{len(plugins)} plugins updated in last {days_ago} days")
        return filtered
    
    def filter_by_tags(self, plugins: List[Dict], target_tags: List[str]) -> List[Dict]:
        """
        Filter plugins with specific functionality tags
        High-value tags for CVE hunting:
        - 'ajax', 'rest-api', 'file-upload', 'authentication', 'user-management'
        - 'database', 'security', 'forms', 'payment', 'e-commerce'
        """
        filtered = []
        
        for plugin in plugins:
            tags_data = plugin.get('tags', {})
            
            # Tags can be either dict or list depending on API response
            if isinstance(tags_data, dict):
                plugin_tags = [t.lower() for t in tags_data.keys()]
            elif isinstance(tags_data, list):
                plugin_tags = [t.lower() for t in tags_data]
            else:
                plugin_tags = []
            
            # Check if any target tag matches
            for target_tag in target_tags:
                if target_tag.lower() in plugin_tags:
                    filtered.append(plugin)
                    break
        
        print(f"[FILTER] {len(filtered)}/{len(plugins)} plugins match tag criteria")
        return filtered
    
    def prioritize_plugins(self, plugins: List[Dict]) -> List[Dict]:
        """
        Prioritize plugins by CVE hunting value
        Scoring factors:
        1. Popularity (more installs = higher impact CVE)
        2. Recent updates (new features = new bugs)
        3. High-risk functionality (file uploads, auth, payments)
        """
        print("[PRIORITY] Calculating CVE hunting scores...")
        
        high_risk_tags = [
            'file-upload', 'upload', 'authentication', 'user-management', 'login',
            'payment', 'e-commerce', 'woocommerce', 'ajax', 'rest-api', 'api',
            'database', 'sql', 'admin', 'security', 'membership', 'forms'
        ]
        
        for plugin in plugins:
            score = 0
            
            # Factor 1: Install count (0-40 points)
            installs = plugin.get('active_installs', 0)
            if installs >= 1000000:
                score += 40
            elif installs >= 100000:
                score += 30
            elif installs >= 10000:
                score += 20
            elif installs >= 1000:
                score += 10
            
            # Factor 2: Recent updates (0-30 points)
            try:
                last_updated_str = plugin.get('last_updated', '')
                last_updated = datetime.strptime(last_updated_str.split()[0], '%Y-%m-%d')
                days_ago = (datetime.now() - last_updated).days
                
                if days_ago <= 30:
                    score += 30
                elif days_ago <= 90:
                    score += 20
                elif days_ago <= 180:
                    score += 10
            except (ValueError, IndexError, AttributeError):
                pass  # Skip scoring if date parsing fails
            
            # Factor 3: High-risk functionality (0-30 points)
            tags_data = plugin.get('tags', {})
            # Tags can be either dict or list depending on API response
            if isinstance(tags_data, dict):
                plugin_tags = [t.lower() for t in tags_data.keys()]
            elif isinstance(tags_data, list):
                plugin_tags = [t.lower() for t in tags_data]
            else:
                plugin_tags = []
            
            risk_tag_count = sum(1 for tag in high_risk_tags if tag in plugin_tags)
            score += min(risk_tag_count * 10, 30)
            
            plugin['cve_hunting_score'] = score
        
        # Sort by score (descending)
        plugins.sort(key=lambda p: p['cve_hunting_score'], reverse=True)
        
        print("[PRIORITY] Plugins prioritized by hunting value")
        return plugins
    
    def download_plugin(self, plugin: Dict, version: Optional[str] = None) -> bool:
        """Download a single plugin"""
        slug = plugin['slug']
        
        # Use specific version or latest
        if version:
            download_url = f"{self.download_base}{slug}.{version}.zip"
            filename = f"{slug}.{version}.zip"
        else:
            download_url = f"{self.download_base}{slug}.zip"
            filename = f"{slug}.zip"
        
        output_path = self.output_dir / filename
        
        # Skip if already downloaded
        if output_path.exists():
            print(f"[SKIP] {slug} (already exists)")
            self.skipped_count += 1
            return True
        
        try:
            print(f"[DOWNLOAD] {slug} ({plugin.get('active_installs', 0):,} installs, "
                  f"score: {plugin.get('cve_hunting_score', 0)})")
            
            response = self.session.get(download_url, timeout=60)
            response.raise_for_status()
            
            # Verify it's a valid ZIP
            try:
                zip_check = zipfile.ZipFile(io.BytesIO(response.content))
                zip_check.close()
            except zipfile.BadZipFile:
                print(f"[ERROR] {slug} - Invalid ZIP file")
                self.failed_count += 1
                return False
            
            # Save to disk
            output_path.write_bytes(response.content)
            
            self.downloaded_count += 1
            print(f"[OK] {slug} saved to {output_path}")
            
            # Be nice to WordPress.org servers
            time.sleep(1)
            
            return True
            
        except requests.RequestException as e:
            print(f"[ERROR] {slug} - Download failed: {e}")
            self.failed_count += 1
            return False
        except Exception as e:
            print(f"[ERROR] {slug} - Unexpected error: {e}")
            self.failed_count += 1
            return False
    
    def extract_plugins(self, extract_dir: Optional[str] = None):
        """Extract all downloaded ZIP files"""
        if extract_dir:
            extract_path = Path(extract_dir)
        else:
            extract_path = self.output_dir / "extracted"
        
        extract_path.mkdir(parents=True, exist_ok=True)
        
        print(f"\n[EXTRACT] Extracting plugins to {extract_path}...")
        
        zip_files = list(self.output_dir.glob("*.zip"))
        extracted = 0
        
        for zip_file in zip_files:
            try:
                with zipfile.ZipFile(zip_file, 'r') as zip_ref:
                    zip_ref.extractall(extract_path)
                    extracted += 1
                    print(f"[OK] Extracted {zip_file.name}")
            except Exception as e:
                print(f"[ERROR] Failed to extract {zip_file.name}: {e}")
        
        print(f"\n[EXTRACT] Extracted {extracted}/{len(zip_files)} plugins")
        print(f"[EXTRACT] Ready to scan: {extract_path}")
        
        return extract_path
    
    def generate_report(self, plugins: List[Dict]):
        """Generate download report with plugin metadata"""
        report_path = self.output_dir / "download_report.json"
        
        def normalize_tags(tags_data):
            """Normalize tags to list (handles dict or list)"""
            if isinstance(tags_data, dict):
                return list(tags_data.keys())
            elif isinstance(tags_data, list):
                return tags_data
            else:
                return []
        
        report = {
            'timestamp': datetime.now().isoformat(),
            'total_plugins': len(plugins),
            'downloaded': self.downloaded_count,
            'skipped': self.skipped_count,
            'failed': self.failed_count,
            'plugins': [
                {
                    'slug': p['slug'],
                    'name': p['name'],
                    'version': p['version'],
                    'author': p['author'],
                    'active_installs': p.get('active_installs', 0),
                    'last_updated': p.get('last_updated'),
                    'cve_hunting_score': p.get('cve_hunting_score', 0),
                    'tags': normalize_tags(p.get('tags', {})),
                    'homepage': p.get('homepage', ''),
                    'download_link': f"https://downloads.wordpress.org/plugin/{p['slug']}.zip"
                }
                for p in plugins
            ]
        }
        
        with open(report_path, 'w', encoding='utf-8') as f:
            json.dump(report, f, indent=2)
        
        print(f"\n[REPORT] Saved to {report_path}")
    
    def print_summary(self):
        """Print download summary"""
        print("\n" + "="*60)
        print("DOWNLOAD SUMMARY")
        print("="*60)
        print(f"Downloaded:  {self.downloaded_count}")
        print(f"Skipped:     {self.skipped_count} (already existed)")
        print(f"Failed:      {self.failed_count}")
        print(f"Total:       {self.downloaded_count + self.skipped_count + self.failed_count}")
        print("="*60 + "\n")


def preset_popular_plugins(limit: int = 100) -> Dict:
    """Preset: Top popular plugins"""
    return {
        'browse': 'popular',
        'per_page': min(limit, 250),
        'page': 1
    }


def preset_recently_updated(days: int = 30, limit: int = 100) -> Dict:
    """Preset: Recently updated plugins"""
    return {
        'browse': 'updated',
        'per_page': min(limit, 250),
        'page': 1
    }


def preset_high_risk_functionality(limit: int = 100) -> Dict:
    """Preset: Plugins with high-risk functionality"""
    return {
        'tag': 'ajax',  # Can search one tag at a time
        'per_page': min(limit, 250),
        'page': 1
    }


def preset_medium_popularity(limit: int = 100) -> Dict:
    """Preset: Medium popularity (10k-100k installs) - less scrutinized"""
    return {
        'browse': 'popular',
        'per_page': 250,  # Fetch max per page for better filtering
        'page': 1  # Will filter by install count
    }


def main():
    parser = argparse.ArgumentParser(
        description='Download WordPress plugins for vulnerability research',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Download top 50 popular plugins
  python bulk_plugin_downloader.py --preset popular --limit 50

  # Download recently updated plugins (last 30 days)
  python bulk_plugin_downloader.py --preset recent --limit 100

  # Download plugins with specific tag
  python bulk_plugin_downloader.py --search ajax --limit 50

  # Download with custom filters
  python bulk_plugin_downloader.py --min-installs 10000 --max-installs 100000 --days 90 --limit 200

  # Download and auto-extract
  python bulk_plugin_downloader.py --preset popular --limit 50 --extract

Presets (with smart install filters for CVE hunting):
  popular   - 100k+ installs (high-impact CVEs, well-maintained)
  recent    - 1k-500k installs, updated in last 30 days (new bugs)
  medium    - 10k-100k installs (sweet spot: less scrutinized)
  risky     - 1k-500k installs with high-risk tags (uploads, auth, ajax)
        """
    )
    
    parser.add_argument('--preset', choices=['popular', 'recent', 'medium', 'risky'],
                       help='Use preset search criteria')
    parser.add_argument('--search', help='Search term')
    parser.add_argument('--tag', help='Plugin tag (ajax, security, e-commerce, etc.)')
    parser.add_argument('--limit', type=int, default=100,
                       help='Maximum plugins to download (default: 100)')
    parser.add_argument('--min-installs', type=int, default=1000,
                       help='Minimum active installs (default: 1000)')
    parser.add_argument('--max-installs', type=int,
                       help='Maximum active installs (optional)')
    parser.add_argument('--min-downloads', type=int,
                       help='Minimum total downloads (lifetime). Use this instead of --min-installs for broader results')
    parser.add_argument('--max-downloads', type=int,
                       help='Maximum total downloads (optional)')
    parser.add_argument('--days', type=int, default=365,
                       help='Updated within last N days (default: 365)')
    parser.add_argument('--output', default='downloaded_plugins',
                       help='Output directory (default: downloaded_plugins)')
    parser.add_argument('--extract', action='store_true',
                       help='Auto-extract downloaded plugins')
    parser.add_argument('--pages', type=int, default=1,
                       help='Number of pages to fetch (default: 1)')
    
    args = parser.parse_args()
    
    # Initialize downloader
    downloader = WordPressPluginDownloader(output_dir=args.output)
    
    print("\n" + "="*60)
    print("WordPress Plugin Bulk Downloader")
    print("CVE Hunting Edition")
    print("="*60 + "\n")
    
    # Determine search criteria and filters based on preset
    min_installs = args.min_installs
    max_installs = args.max_installs
    
    if args.preset == 'popular':
        criteria = preset_popular_plugins(args.limit)
        # Popular: 100k+ installs (high-impact CVEs)
        if not max_installs:
            min_installs = 100000
        print("[POPULAR] Targeting plugins with 100k+ installs (high-impact CVEs)")
    elif args.preset == 'recent':
        criteria = preset_recently_updated(30, args.limit)
        # Recent: 1k-500k installs (new features = new bugs, but avoid mega-popular)
        if not max_installs:
            min_installs = 1000
            max_installs = 500000
        print("[RECENT] Targeting recently updated plugins (1k-500k installs)")
    elif args.preset == 'medium':
        criteria = preset_medium_popularity(args.limit)
        # Medium: 10k-100k installs (less scrutinized, good for CVE hunting)
        min_installs = 10000
        max_installs = 100000
        print("[MEDIUM] Targeting plugins with 10k-100k installs (less scrutinized)")
    elif args.preset == 'risky':
        # Risky: Use popular browse to get more results, then filter by installs
        criteria = preset_popular_plugins(args.limit)
        # Risky: 50k-500k installs (sweet spot: popular but less scrutinized)
        if not max_installs:
            min_installs = 100000
            max_installs = 1000000
        print("[RISKY] Targeting high-risk plugins (50k-500k installs)")
    else:
        criteria = {'per_page': min(args.limit, 250), 'page': 1}
        if args.search:
            criteria['search'] = args.search
        elif args.tag:
            criteria['tag'] = args.tag
        else:
            # Default to popular browse when no specific search/tag
            # This is critical for high --min-installs values so the API
            # returns plugins sorted by popularity instead of undefined order
            criteria['browse'] = 'popular'
            print(f"[INFO] No preset/search/tag specified, browsing by 'popular'")
    
    # Fetch plugins from multiple pages if requested
    # For medium/risky presets, fetch more pages to ensure enough plugins after filtering
    pages_to_fetch = args.pages
    if args.preset == 'medium' and args.pages == 1:
        pages_to_fetch = 5  # Fetch more pages to get enough medium-popularity plugins
        print(f"[MEDIUM] Fetching {pages_to_fetch} pages to ensure sufficient results after filtering\n")
    elif args.preset == 'risky' and args.pages == 1:
        pages_to_fetch = 10  # Fetch more pages for risky preset to get enough results
        print(f"[RISKY] Fetching {pages_to_fetch} pages to ensure sufficient results after filtering\n")
    
    all_plugins = []
    seen_slugs = set()
    for page in range(1, pages_to_fetch + 1):
        criteria['page'] = page
        plugins = downloader.search_plugins(criteria)
        
        if len(plugins) == 0:
            print(f"[INFO] No more results from API, stopping at page {page}")
            break
        
        # Deduplicate across pages
        new_count = 0
        for plugin in plugins:
            slug = plugin.get('slug', '')
            if slug and slug not in seen_slugs:
                seen_slugs.add(slug)
                all_plugins.append(plugin)
                new_count += 1
        dupes = len(plugins) - new_count
        if dupes > 0:
            print(f"[DEDUP] Page {page}: {new_count} new, {dupes} duplicates skipped")
        
        time.sleep(1)  # Rate limiting
    
    print(f"\n[INFO] Total unique plugins fetched: {len(all_plugins)}")
    
    if not all_plugins:
        print("[ERROR] No plugins found matching criteria")
        return 1
    
    # Apply filters
    print(f"\n[FILTER] Applying filters...")
    
    # If --min-downloads or --max-downloads is specified, filter by total download count
    if args.min_downloads is not None or args.max_downloads is not None:
        min_dl = args.min_downloads or 0
        max_dl = args.max_downloads
        print(f"[FILTER] Download range: {min_dl:,} - {max_dl:,}" if max_dl else f"[FILTER] Minimum downloads: {min_dl:,}")
        filtered = downloader.filter_by_download_count(
            all_plugins,
            min_downloads=min_dl,
            max_downloads=max_dl
        )
    else:
        # Fall back to active_installs filter
        print(f"[FILTER] Install range: {min_installs:,} - {max_installs:,}" if max_installs else f"[FILTER] Minimum active installs: {min_installs:,}")
        filtered = downloader.filter_by_install_count(
            all_plugins,
            min_installs=min_installs,
            max_installs=max_installs
        )
    
    # For risky preset, make last_updated filter optional (only filter if we have too many results)
    if args.preset == 'risky' and len(filtered) < args.limit:
        print(f"[FILTER] Skipping last_updated filter (only {len(filtered)} plugins after install filter, need {args.limit})")
    else:
        filtered = downloader.filter_by_last_updated(filtered, days_ago=args.days)
    
    # Prioritize by CVE hunting value
    prioritized = downloader.prioritize_plugins(filtered)
    
    # Limit results
    download_list = prioritized[:args.limit]
    
    print(f"\n[DOWNLOAD] Downloading {len(download_list)} plugins...")
    print(f"[INFO] Output directory: {downloader.output_dir.absolute()}\n")
    
    # Download plugins
    for i, plugin in enumerate(download_list, 1):
        print(f"[{i}/{len(download_list)}]", end=" ")
        downloader.download_plugin(plugin)
    
    # Print summary
    downloader.print_summary()
    
    # Generate report
    downloader.generate_report(download_list)
    
    # Extract if requested
    if args.extract:
        extract_path = downloader.extract_plugins()
        print(f"\n[OK] Ready to scan: python wp_vuln_scanner.py {extract_path} --parallel")
    else:
        print(f"\nTo extract plugins:")
        print(f"  python bulk_plugin_downloader.py --extract")
        print(f"\nOr scan ZIPs directly:")
        print(f"  python wp_vuln_scanner.py {downloader.output_dir}")
    
    return 0


if __name__ == "__main__":
    sys.exit(main())

