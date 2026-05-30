# decodelabs_tasks
Decodelabs Cyber Security Internship

---

## Project 1 — Password Strength Checker

**Goal:** Evaluate a password against four security rules and return a strength rating.

### How it works

Uses a `PasswordChecker` class with one method per rule:

| Method | Rule | Why it matters |
|---|---|---|
| `check_length()` | 8+ characters | Short passwords are brute-forced in seconds |
| `has_uppercase()` | At least one capital | Eliminates all-lowercase guessing |
| `has_digit()` | At least one number | Breaks up predictable letter patterns |
| `has_symbol()` | At least one special char | Massively expands the keyspace |

Strength rating: **Weak** (0–1 rules passed) / **Medium** (2) / **Strong** (3–4).

### Example output

```
================
Password Analysis
================
Length OK:    ✅ (must be 8+ characters)
Uppercase:    ✅ (must have at least one capital letter)
Digit:        ✅ (must have at least one number)
Symbol:       ❌ (must have at least one special character !@#$%...)
================
Strength:     Medium
================
```

### Deliverables
- [x] Password length check
- [x] Uppercase, digit, and symbol checks
- [x] Strength rating (Weak / Medium / Strong)
- [x] Clear pass/fail breakdown per rule

---

## Project 2 — Caesar Cipher

**Goal:** Encrypt and decrypt messages using a shift-based substitution cipher.

### How it works

Every letter is shifted by a fixed number (`n`) in the alphabet with wrap-around:

```
Encrypt: E(x) = (x + n) % 26
Decrypt: D(x) = (x - n) % 26
```

- Uppercase and lowercase letters are shifted independently (anchored to `A`=65 and `a`=97)
- Spaces, numbers, and punctuation pass through unchanged
- Decryption reuses the encrypt function with a negative shift — no duplicate logic

### Example output

```
Enter your message: Hello World
Enter shift key (1-25): 3

--- Results ---
Original:  Hello World
Encrypted: Khoor Zruog
Decrypted: Hello World
```

### Deliverables
- [x] Encrypt function with modular wrap-around
- [x] Decrypt function (reuses encrypt with `-shift`)
- [x] Case preservation (upper/lower handled separately)
- [x] Non-letter characters passed through unchanged
- [x] Input validation for shift key (1–25 only)

---

## Project 3 — Phishing Awareness Analyzer

**Goal:** Analyze sample emails for phishing indicators and produce a triage verdict.

### How it works

Uses a `PhishingAnalyzer` class that checks an email against 6 categories of red flags drawn from the DecodeLabs Phishing Triage Toolkit:

| Check | Red Flag |
|---|---|
| `check_sender_mismatch()` | Display name doesn't match sender domain (RF-01) |
| `check_urgency()` | Artificial time pressure in subject/body (RF-05) |
| `check_sensitive_request()` | Asks for passwords, MFA codes, or billing info (RF-06) |
| `check_bypass_secrecy()` | "Don't tell anyone" / bypass procedure language (RF-05b) |
| `check_dangerous_attachments()` | Executable or script file attachments (RF-04) |
| `check_suspicious_links()` | URL shorteners, HTTP links, combosquatting, subdomain traps (RF-01) |

**Triage verdict:**
- 0 flags → `SAFE` — Close
- 1–2 flags → `SUSPICIOUS` — Warn User
- 3+ flags → `MALICIOUS` — Block & Escalate

Includes 4 built-in sample emails (3 phishing, 1 legitimate) for immediate testing, plus a manual-entry mode.

### Example output

```
===========================================================
   DecodeLabs Phishing Triage Report
===========================================================
  From:     Microsoft Support <support@logins-updates.com>
  Subject:  URGENT: Your Account Security Alert
  Links:    1 detected
-----------------------------------------------------------
  Red Flags Found: 3

  [1] RF-01: Sender-Domain Mismatch
       Display name says "Microsoft Support" but email routes
       from @logins-updates.com, not @microsoft.com.

  [2] RF-05: Urgency / Pressure Language
       Urgency keywords: "urgent", "immediately", "24 hours".

  [3] RF-01: Combosquatting / Lookalike Domain
       "http://microsoft-secure-login.verify-now.com/auth"
       contains "secure" in an unknown domain.

-----------------------------------------------------------
  Verdict:  [MALICIOUS]
  Action:   BLOCK & ESCALATE — Stop all interaction. Report
            via the security portal immediately.
===========================================================
```

### Key concepts covered
- Phishing taxonomy: Mass Phishing, Spear Phishing, Whaling, BEC
- Attack vectors: Smishing, Vishing, Quishing, Search Engine Phishing
- Domain tricks: Typosquatting, Homoglyph attacks, Combosquatting, Subdomain traps
- Cognitive triggers: Authority, Urgency, Curiosity, Fear/Greed
- The 11 red flags from the DecodeLabs toolkit (RF-01 through RF-11)
- Golden rule: **Pause → Verify → Report**

### Deliverables
- [x] Identifies suspicious keywords and links
- [x] Lists all red flags with explanations
- [x] Explains why each indicator makes the message unsafe
- [x] Triage verdict with actionable outcome
- [x] Sample phishing emails for demonstration

---

## Files

| File | Project |
|---|---|
| `Project 1 Password Strength Checker.py` | Project 1 |
| `Project 2 Ceaser Cipher.py` | Project 2 |
| `Project 3 Phishing Analyzer.py` | Project 3 |
