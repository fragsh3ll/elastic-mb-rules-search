# Elastic EDR Rules Search & Download Tool

A Python script that allows you to search and download Windows behavior rules from the [Elastic protections-artifacts repository](https://github.com/elastic/protections-artifacts/tree/main/behavior/rules/windows) in real-time.

## Features

- Real-time search by title or filename
- Download individual rules or multiple selections (e.g., `1,3,5` or `1-5`)
- Bulk download all matching rules
- Smart caching - rules are cached locally and only refreshed when the repository changes
- Fast parallel loading with 20 threads
- Automatic update detection via GitHub ETags

## Installation

1. Clone the repository:

```bash
git clone https://github.com/fragsh3ll/elastic-mb-rules-search.git
cd elastic-mb-rules-search
```

2. Install Python dependencies:

```bash
pip install -r requirements.txt
```

## Usage

Run the script:

```bash
python elastic_rules_search.py
```

### How it works

1. The script fetches the list of all Windows behavior rules from GitHub
2. It loads the metadata (title) from each TOML file using parallel requests
3. Rules are cached locally in `rules_cache.json` for faster subsequent launches
4. The cache automatically updates when GitHub repository changes
5. You can search for rules by entering keywords
6. Select which rule(s) to download (supports single, multiple, ranges, or all)
7. Specify the output directory

### Example Session

```
================================================================================
Elastic EDR Rules Search & Download Tool
================================================================================

Fetching rules list from GitHub...
Found 716 TOML files. Loading rule metadata...
  Loading... 716/716
Successfully loaded 716 rules.

# On subsequent runs:
Loaded 716 rules from cache (last updated: 2025-11-15 11:35:49)
Cache is up to date.

================================================================================
Enter search query (or 'r' to refresh cache, 'q' to quit): credential access lsass

================================================================================
Found 5 rule(s) matching 'credential access lsass':
================================================================================

1. LSASS Access Attempt from an Unsigned Executable
   File: credential_access_lsass_access_attempt_from_an_unsigned_executable.toml

2. LSASS Access Attempt from Unbacked Memory
   File: credential_access_lsass_access_attempt_from_unbacked_memory.toml

3. LSASS Memory Dump via MiniDumpWriteDump
   File: credential_access_lsass_memory_dump_via_minidumpwritedump.toml

Enter rule number(s) to download (e.g., '1', '1,3,5', '1-5'), 'a' for all, or 'q' to quit: 1,3

Enter output directory (default: current directory): ./rules

Downloading 2 rules to ./rules...

Downloading: credential_access_lsass_access_attempt_from_an_unsigned_executable.toml...
Successfully downloaded to: ./rules/credential_access_lsass_access_attempt_from_an_unsigned_executable.toml

Downloading: credential_access_lsass_memory_dump_via_minidumpwritedump.toml...
Successfully downloaded to: ./rules/credential_access_lsass_memory_dump_via_minidumpwritedump.toml

Successfully downloaded 2/2 rules
```

## Commands

- **Search**: Enter any keyword to search for rules
- **Download single rule**: Enter a rule number (e.g., `1`)
- **Download multiple rules**: Enter comma-separated numbers (e.g., `1,3,5`)
- **Download range**: Use dash notation (e.g., `1-5` for rules 1 through 5)
- **Combine formats**: Mix ranges and individual (e.g., `1-3,7,9-10`)
- **Download all results**: Enter `a` to download all matching rules
- **Refresh cache**: Enter `r` to force refresh from GitHub
- **Quit**: Enter `q` at any prompt to exit

## Requirements

- Python 3.7+
- Internet connection (to fetch rules from GitHub)

## Performance

- **First run**: ~6-8 seconds (builds cache with parallel fetching)
- **Subsequent runs**: ~0.1 seconds (loads from cache)
- **Cache auto-updates**: Automatically detects repository changes via ETag

## Cache Management

The script creates a `rules_cache.json` file to store rule metadata. This cache:
- Speeds up loading by 60x (from ~7s to ~0.1s)
- Automatically checks for GitHub updates using ETags
- Can be manually refreshed by entering `r` in the search prompt
- Falls back to cached data if GitHub is unavailable

## License

This tool is provided as-is for working with Elastic's publicly available protection rules.
