# Caesar Cipher — Project 2 | DecodeLabs Cybersecurity Internship
# The idea is simple: shift every letter in a message by a fixed number.
# A becomes D, B becomes E, and so on. To get the original back, shift in reverse.


def encrypt(text, shift):
    result = ""
    for char in text:
        if char.isupper():
            # Uppercase: normalise to 0-25, shift, wrap around, then convert back
            result += chr((ord(char) - 65 + shift) % 26 + 65)
        elif char.islower():
            # Lowercase: same logic but anchored to 'a' (ASCII 97) instead of 'A' (65)
            result += chr((ord(char) - 97 + shift) % 26 + 97)
        else:
            # Spaces, numbers, punctuation — leave them exactly as they are
            result += char
    return result


def decrypt(text, shift):
    # Decryption is just encryption in the opposite direction
    return encrypt(text, -shift)


def get_shift():
    # Keep asking until the user gives us a valid whole number between 1 and 25
    while True:
        try:
            shift = int(input("Enter shift key (1-25): "))
            if 1 <= shift <= 25:
                return shift
            print("Shift must be between 1 and 25.")
        except ValueError:
            # Catches things like the user typing "three" instead of 3
            print("Invalid input. Please enter a number.")


def main():
    print("=" * 40)
    print("   DecodeLabs Caesar Cipher Tool")
    print("=" * 40)

    while True:
        message = input("\nEnter your message: ")
        shift = get_shift()

        encrypted = encrypt(message, shift)
        decrypted = decrypt(encrypted, shift)

        # Show all three so the user can visually confirm it worked
        print("\n--- Results ---")
        print(f"Original:  {message}")
        print(f"Encrypted: {encrypted}")
        print(f"Decrypted: {decrypted}")

        again = input("\nEncrypt another message? (yes/no): ").strip().lower()
        if again != "yes":
            print("\nMission complete. Stay secure.")
            break


main()
