---
name: markdown-toc-helper
description: Generates a clean table of contents for Markdown documentation files.
---

# Markdown TOC Helper

## Usage
1. Read the target `.md` file.
2. Extract all `##` and `###` headings.
3. Format them as nested Markdown anchor links at the top of the document.

## Rules
- Do not modify code blocks or YAML frontmatter.
- Keep existing heading text intact.
