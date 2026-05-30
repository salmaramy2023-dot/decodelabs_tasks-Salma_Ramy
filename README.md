# decodelabs_tasks
Decodelabs Cyber Security Internship

A collection of projects completed as part of the DecodeLabs Industrial Training Kit, Cybersecurity Track — Batch 2026.

---

## Project 1: Password Strength Checker

### What This Is

A Python command-line tool that analyses a password against four security rules and gives it a strength rating of Weak, Medium, or Strong. Each rule has its own method inside a `PasswordChecker` class, making the logic clean and easy to follow.

### How to Run

```
python "Project 1 Password Strength Checker.py"
```

### Example

```
Enter Password: hello

================
Password Analysis
================
Length OK:    ❌ (must be 8+ characters)
Uppercase:    ❌ (must have at least one capital letter)
Digit:        ❌ (must have at least one number)
Symbol:       ❌ (must have at least one special character !@#$%...)
================
Strength:     Weak
================
```

### How It Works

The `PasswordChecker` class checks four criteria and counts how many pass:

| Rule | What it checks |
|---|---|
| `check_length()` | Password is at least 8 characters |
| `has_uppercase()` | Contains at least one capital letter |
| `has_digit()` | Contains at least one number |
| `has_symbol()` | Contains a special character (`!@#$%^&*` etc.) |

The count maps to a rating: **0–1 = Weak, 2 = Medium, 3–4 = Strong**

### Deliverables Checklist

- [x] Check password length
- [x] Check for uppercase letters, digits, and symbols
- [x] Display a pass/fail breakdown for each rule
- [x] Give an overall strength rating

---

## Files

| File | Description |
|---|---|
| `Project 1 Password Strength Checker.py` | Password analysis tool |
| `README.md` | This file |

---

*Built as part of the DecodeLabs Industrial Training Kit — Cybersecurity Track*
