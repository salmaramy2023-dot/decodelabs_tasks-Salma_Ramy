# Password Strength Checker — Project 1 | DecodeLabs Cybersecurity Internship
# Checks a password against four security rules and gives it a strength rating.
# Built using a class so each rule has its own clean, testable method.


class PasswordChecker:
    def __init__(self, password):
        self.password = password

    def check_length(self):
        # Short passwords are the easiest to crack — 8 characters is the bare minimum
        return len(self.password) >= 8

    def has_uppercase(self):
        # Mixing cases means an attacker can't just try all-lowercase combinations
        return any(c.isupper() for c in self.password)

    def has_digit(self):
        # Numbers break up predictable letter patterns
        return any(c.isdigit() for c in self.password)

    def has_symbol(self):
        # Special characters massively expand the number of possible passwords
        return any(c in "!@#$%^&*()_+-=./" for c in self.password)

    def get_strength(self):
        # Count how many of the four criteria the password passes
        criteria = [self.check_length(), self.has_uppercase(), self.has_digit(), self.has_symbol()]
        strength = sum(criteria)

        # 0-1 passed = Weak, 2 passed = Medium, 3-4 passed = Strong
        if strength <= 1:
            return "Weak"
        elif strength == 2:
            return "Medium"
        else:
            return "Strong"

    def display_result(self):
        # Show a clear pass/fail breakdown for each rule so the user knows exactly what to fix
        print(f"\n================")
        print("Password Analysis")
        print("================")
        print(f"Length OK:    {'✅' if self.check_length() else '❌'} (must be 8+ characters)")
        print(f"Uppercase:    {'✅' if self.has_uppercase() else '❌'} (must have at least one capital letter)")
        print(f"Digit:        {'✅' if self.has_digit() else '❌'} (must have at least one number)")
        print(f"Symbol:       {'✅' if self.has_symbol() else '❌'} (must have at least one special character !@#$%...)")
        print("================")
        print(f"Strength:     {self.get_strength()}")
        print("================")


def main():
    checker = PasswordChecker(input("Enter Password:").strip())
    checker.display_result()


main()
