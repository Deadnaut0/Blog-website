---
title: "HatchZip – Archive Extraction Resume-State Tampering"
date: 2026-11-05
draft: false
description: "Hatchzip vulnerability i found"
tags: ["vulnerability"]
categories: ["Bug bounty", "research"]
---



**[GHSA-wvr2-58h7-r4f2](https://github.com/xevrion/hatchzip/security/advisories/GHSA-wvr2-58h7-r4f2)**

- **Project:** [HatchZip](https://github.com/xevrion/hatchzip)
- **Severity:** Moderate (CVSS 3.1: 5.5)
- **Affected versions:** `hatchzip` and `hatchzip-core` <= `0.1.8`
- **Patched version:** `0.1.9`
- **Weaknesses:** CWE-73, CWE-345
- **Credit:** [Deadnaut0](https://github.com/Deadnaut0) (Reporter)

Discovered a vulnerability in HatchZip's archive extraction and resume mechanism that allows crafted archive entries to overwrite extraction progress files and tamper with saved resume state.

By exploiting the interaction between archive layout validation, progress-file handling, and resume logic, an attacker can bypass existing file collision checks and overwrite pre-existing files without the usual replacement confirmation.

I developed a proof of concept demonstrating the issue on Linux x86_64, resulting in unauthorized file modification and potential data loss.

**Impact:** File integrity compromise and potential data loss during archive extraction.
