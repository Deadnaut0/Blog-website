---
title: "VoidAuth – Password Change Does Not Revoke Existing OIDC Sessions"
date: 2026-12-15
draft: false
description: "VoidAuth vulnerability i found"
tags: ["vulnerability"]
categories: ["Bug bounty", "research"]
---



**[GHSA-hj3g-r85j-36jv](https://github.com/voidauth/voidauth/security/advisories/GHSA-hj3g-r85j-36jv)**

- **Project:** [VoidAuth](https://github.com/voidauth/voidauth)
- **Severity:** Moderate
- **Affected versions:** `<= 1.19.3`
- **Patched version:** `1.19.4`
- **Weakness:** CWE-613 – Insufficient Session Expiration
- **CVE:** No known CVE
- **Credit:** [Deadnaut0](https://github.com/Deadnaut0) (Reporter)

Discovered a session management vulnerability in VoidAuth's self-service password change functionality. Changing an account password did not invalidate other active OIDC sessions, allowing previously authenticated sessions to remain valid even after the password was updated.

I identified the issue by examining the password-change and password-recovery handlers, discovering that the latter properly invalidated existing sessions while the former did not.

I developed a proof of concept using two independent authenticated sessions on a local VoidAuth instance with SQLite. After changing the password through one session, I verified that the second session could still access authenticated endpoints.

**Impact:** An attacker who already possesses a valid session can retain access to the account after its owner changes their password, potentially continuing to initiate SSO flows for applications accessible to that account.

The vulnerability was responsibly reported and fixed in version `1.19.4`.
