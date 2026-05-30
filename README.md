# DecodeLabs Cybersecurity Internship — Batch 2026

A collection of projects completed as part of the DecodeLabs Industrial Training Kit, Cybersecurity Track.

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

### Project Deliverables Checklist

- [x] Check password length
- [x] Check for uppercase letters, digits, and symbols
- [x] Display a pass/fail breakdown for each rule
- [x] Give an overall strength rating

---

## Project 2: Caesar Cipher

### What This Is

A Python command-line tool that encrypts and decrypts text using the Caesar Cipher — one of the oldest and most fundamental encryption techniques in cryptography.

You type a message, pick a shift number, and the program scrambles your text by sliding every letter that many positions forward in the alphabet. To get the original back, it slides them the same number of positions in reverse.

---

### How to Run

Make sure you have Python installed, then run:

```
python "Project 2 Ceaser Cipher.py"
```

The program will prompt you for everything it needs.

---

### Example

```
Enter your message: Hello World
Enter shift key (1-25): 3

--- Results ---
Original:  Hello World
Encrypted: Khoor Zruog
Decrypted: Hello World
```

---

### How It Works

The core logic is one formula applied to each letter:

**Encryption:** `(letter_position + shift) % 26`

**Decryption:** `(letter_position - shift) % 26`

The `% 26` is what makes the alphabet wrap around — so shifting `Z` by 1 gives `A`, not some character that doesn't exist.

Spaces, numbers, and punctuation are left completely unchanged.

---

### Project Deliverables Checklist

- [x] Encrypt user text using Caesar Cipher logic
- [x] Decrypt the encrypted text back to the original
- [x] Display original, encrypted, and decrypted output
- [x] Handle edge cases (spaces, punctuation, numbers)
- [x] Input validation on the shift key
- [x] Loop so the user can encrypt multiple messages

---

### Known Limitation

The Caesar Cipher is intentionally weak — there are only 25 possible keys, so anyone can brute-force it in seconds. It's a learning tool, not a production encryption method. Real-world encryption (like AES-256) uses keys with billions of possible combinations and far more complex mathematics.

---

### Files

| File | Description |
|---|---|
| `Project 1 Password Strength Checker.py` | Password analysis tool |
| `Project 2 Ceaser Cipher.py` | Caesar Cipher encrypt/decrypt tool |
| `README.md` | This file |

---

*Built as part of the DecodeLabs Industrial Training Kit — Cybersecurity Track*
