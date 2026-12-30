---
title: "HatchZip – Default Extraction Directory Traversal"
date: 2026-11-05
draft: false
description: "Hatchzip vulnerability i found"
tags: ["vulnerability"]
categories: ["Bug bounty", "research"]
---


**[GHSA-rhvf-79m9-6j2g](https://github.com/xevrion/hatchzip/security/advisories/GHSA-rhvf-79m9-6j2g)**

- **Project:** [HatchZip](https://github.com/xevrion/hatchzip)
- **Severity:** Moderate (CVSS 3.1: 4.4)
- **Affected versions:** `hatchzip` and `hatchzip-core` <= `0.1.8`
- **Patched version:** `0.1.9`
- **Weakness:** CWE-22 – Path Traversal
- **Credit:** [Deadnaut0](https://github.com/Deadnaut0) (Reporter)

Discovered a path-handling vulnerability in HatchZip's default extraction directory generation. The application failed to validate directory names derived from archive filenames, allowing specially crafted filenames to manipulate the extraction destination.

By crafting an archive filename that resolves to a parent directory, I demonstrated that files could be written outside the intended extraction location, potentially affecting sensitive files and user configuration directories.

I developed and tested proof-of-concept archives on Linux x86_64, demonstrating unintended file writes and existing-file replacement when the `--replace` option was enabled.

**Impact:** Unauthorized file modification outside the intended extraction directory, potentially resulting in configuration tampering and data loss.
