#!/usr/bin/env python3
"""
Elastic EDR Rules Search and Download Tool

This script allows you to search and download Windows behavior rules
from the Elastic protections-artifacts repository in real-time.
"""

import os
import sys
import requests
from typing import List, Dict, Optional
import toml
import json
import hashlib
from dataclasses import dataclass, asdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime


@dataclass
class Rule:
    """Represents an EDR rule"""
    filename: str
    title: str
    download_url: str


class ElasticRulesSearcher:
    """Search and download Elastic EDR rules from GitHub"""
    
    BASE_URL = "https://api.github.com/repos/elastic/protections-artifacts/contents/behavior/rules/windows"
    RAW_URL_BASE = "https://raw.githubusercontent.com/elastic/protections-artifacts/main/behavior/rules/windows"
    CACHE_FILE = "rules_cache.json"
    
    def __init__(self):
        self.rules: List[Rule] = []
        self.repo_etag: Optional[str] = None
        
    def fetch_rules_list(self, force_refresh: bool = False) -> bool:
        """Fetch the list of rules from GitHub or load from cache"""
        # Try to load from cache first
        if not force_refresh and self._load_from_cache():
            # Check if repository has been updated
            if self._check_for_updates():
                print("Cache is up to date.\n")
                return True
            else:
                print("Repository has been updated. Refreshing cache...")
        
        print("Fetching rules list from GitHub...")
        try:
            response = requests.get(self.BASE_URL, timeout=10)
            response.raise_for_status()
            
            # Store ETag for future cache validation
            self.repo_etag = response.headers.get('ETag', '')
            
            files = response.json()
            toml_files = [f for f in files if f['name'].endswith('.toml')]
            
            print(f"Found {len(toml_files)} TOML files. Loading rule metadata...")
            
            # Fetch metadata for each rule using ThreadPoolExecutor
            rules = []
            with ThreadPoolExecutor(max_workers=20) as executor:
                # Submit all tasks
                future_to_file = {
                    executor.submit(self._fetch_rule_metadata, file_info): file_info 
                    for file_info in toml_files
                }
                
                # Process completed tasks
                completed = 0
                for future in as_completed(future_to_file):
                    completed += 1
                    if completed % 50 == 0 or completed == len(toml_files):
                        print(f"  Loading... {completed}/{len(toml_files)}")
                    
                    rule = future.result()
                    if rule:
                        rules.append(rule)
            
            self.rules = rules
            self._save_to_cache()
            print(f"Successfully loaded {len(self.rules)} rules.\n")
            return True
            
        except requests.RequestException as e:
            print(f"Error fetching rules list: {e}")
            # Try to use cached data if available
            if self._load_from_cache():
                print("Using cached data...\n")
                return True
            return False
    
    def _fetch_rule_metadata(self, file_info: dict) -> Optional[Rule]:
        """Fetch metadata for a single rule"""
        title = self._fetch_rule_title(file_info['name'])
        if title:
            return Rule(
                filename=file_info['name'],
                title=title,
                download_url=file_info['download_url']
            )
        return None
    
    def _load_from_cache(self) -> bool:
        """Load rules from cache file"""
        if not os.path.exists(self.CACHE_FILE):
            return False
        
        try:
            with open(self.CACHE_FILE, 'r', encoding='utf-8') as f:
                cache_data = json.load(f)
            
            self.repo_etag = cache_data.get('etag', '')
            cached_time = cache_data.get('timestamp', '')
            
            # Convert dict back to Rule objects
            self.rules = [
                Rule(**rule_data) 
                for rule_data in cache_data.get('rules', [])
            ]
            
            if self.rules:
                print(f"Loaded {len(self.rules)} rules from cache (last updated: {cached_time})")
                return True
            
        except Exception as e:
            print(f"Error loading cache: {e}")
        
        return False
    
    def _save_to_cache(self) -> bool:
        """Save rules to cache file"""
        try:
            cache_data = {
                'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                'etag': self.repo_etag,
                'rules': [asdict(rule) for rule in self.rules]
            }
            
            with open(self.CACHE_FILE, 'w', encoding='utf-8') as f:
                json.dump(cache_data, f, indent=2)
            
            return True
        except Exception as e:
            print(f"Warning: Could not save cache: {e}")
            return False
    
    def _check_for_updates(self) -> bool:
        """Check if the repository has been updated since cache was created"""
        if not self.repo_etag:
            return False
        
        try:
            # Use HEAD request to check ETag without downloading content
            response = requests.head(self.BASE_URL, timeout=5)
            current_etag = response.headers.get('ETag', '')
            
            return current_etag == self.repo_etag
        except Exception:
            # If we can't check, assume cache is valid
            return True
    
    def _fetch_rule_title(self, filename: str) -> Optional[str]:
        """Fetch the title from a TOML file"""
        try:
            url = f"{self.RAW_URL_BASE}/{filename}"
            response = requests.get(url, timeout=5)
            response.raise_for_status()
            
            # Parse TOML content
            content = toml.loads(response.text)
            
            # Extract title from the rule metadata
            if 'rule' in content and 'name' in content['rule']:
                return content['rule']['name']
            elif 'metadata' in content and 'name' in content['metadata']:
                return content['metadata']['name']
            
            # Fallback: use filename without extension
            return filename.replace('.toml', '').replace('_', ' ').title()
            
        except Exception:
            # If we can't parse, use filename as fallback
            return filename.replace('.toml', '').replace('_', ' ').title()
    
    def search_rules(self, query: str) -> List[Rule]:
        """Search rules by title (case-insensitive)"""
        query_lower = query.lower()
        return [
            rule for rule in self.rules
            if query_lower in rule.title.lower() or query_lower in rule.filename.lower()
        ]
    
    def download_rule(self, rule: Rule, output_dir: str = ".") -> bool:
        """Download a specific rule"""
        try:
            print(f"\nDownloading: {rule.filename}...")
            response = requests.get(rule.download_url, timeout=10)
            response.raise_for_status()
            
            # Ensure output directory exists
            os.makedirs(output_dir, exist_ok=True)
            
            # Write file
            output_path = os.path.join(output_dir, rule.filename)
            with open(output_path, 'w', encoding='utf-8') as f:
                f.write(response.text)
            
            print(f"✓ Successfully downloaded to: {output_path}")
            return True
            
        except Exception as e:
            print(f"✗ Error downloading rule: {e}")
            return False


def display_results(rules: List[Rule], query: str):
    """Display search results"""
    if not rules:
        print(f"\nNo rules found matching '{query}'")
        return
    
    print(f"\n{'='*80}")
    print(f"Found {len(rules)} rule(s) matching '{query}':")
    print(f"{'='*80}\n")
    
    for idx, rule in enumerate(rules, 1):
        print(f"{idx}. {rule.title}")
        print(f"   File: {rule.filename}")
        print()


def get_user_choice(max_choice: int) -> Optional[List[int]]:
    """Get user's selection (supports multiple selections)"""
    while True:
        choice = input(f"\nEnter rule number(s) to download (e.g., '1', '1,3,5', '1-5'), 'a' for all, or 'q' to quit: ").strip().lower()
        
        if choice == 'q':
            return None
        elif choice == 'a':
            return [-1]  # Special value for "all"
        else:
            try:
                selections = []
                # Parse comma-separated values and ranges
                for part in choice.split(','):
                    part = part.strip()
                    if '-' in part:
                        # Handle ranges like "1-5"
                        start, end = part.split('-')
                        start, end = int(start.strip()), int(end.strip())
                        if start > end:
                            start, end = end, start
                        selections.extend(range(start, end + 1))
                    else:
                        # Handle single numbers
                        selections.append(int(part))
                
                # Validate all selections
                if all(1 <= num <= max_choice for num in selections):
                    return sorted(set(selections))  # Remove duplicates and sort
                else:
                    print(f"Please enter numbers between 1 and {max_choice}")
            except ValueError:
                print("Invalid input. Use formats like '1', '1,3,5', or '1-5'")


def main():
    """Main function"""
    print("="*80)
    print("Elastic EDR Rules Search & Download Tool")
    print("="*80)
    print()
    
    # Initialize searcher
    searcher = ElasticRulesSearcher()
    
    # Fetch rules list
    if not searcher.fetch_rules_list():
        print("Failed to fetch rules. Exiting.")
        sys.exit(1)
    
    # Main search loop
    while True:
        print("\n" + "="*80)
        query = input("Enter search query (or 'r' to refresh cache, 'q' to quit): ").strip()
        
        if query.lower() == 'q':
            print("\nGoodbye!")
            break
        
        if query.lower() == 'r':
            print("\nRefreshing cache...")
            searcher.fetch_rules_list(force_refresh=True)
            continue
        
        if not query:
            print("Please enter a search term.")
            continue
        
        # Search for rules
        results = searcher.search_rules(query)
        display_results(results, query)
        
        if not results:
            continue
        
        # Let user select and download
        choices = get_user_choice(len(results))
        
        if choices is None:
            continue
        elif -1 in choices:
            # Download all
            output_dir = input("\nEnter output directory (default: ./rules): ").strip() or "./rules"
            print(f"\nDownloading all {len(results)} rules to {output_dir}...")
            
            success_count = 0
            for rule in results:
                if searcher.download_rule(rule, output_dir):
                    success_count += 1
            
            print(f"\n✓ Successfully downloaded {success_count}/{len(results)} rules")
        else:
            # Download selected rules
            output_dir = input("\nEnter output directory (default: current directory): ").strip() or "."
            
            if len(choices) == 1:
                rule = results[choices[0] - 1]
                searcher.download_rule(rule, output_dir)
            else:
                print(f"\nDownloading {len(choices)} rules to {output_dir}...")
                success_count = 0
                for choice in choices:
                    rule = results[choice - 1]
                    if searcher.download_rule(rule, output_dir):
                        success_count += 1
                print(f"\n✓ Successfully downloaded {success_count}/{len(choices)} rules")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\nInterrupted by user. Exiting...")
        sys.exit(0)
