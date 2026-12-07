/**
Programming Exercise 3
File Name: Cryptographer.h
A cryptographer class that encrypts and decrypts text with two
Vigenere ciphers: one alphabetic and one numeric. Each
cipher only changes the characters of the same type and passes every
other character through unchanged, so encryptCredential and
decryptCredential can correctly encrypt or decrypt its letters and its digits.

@author Jack Bertsch
@version 1.0
*/
#ifndef CRYPTOGRAPHER_H
#define CRYPTOGRAPHER_H

#include <cctype>
#include <string>

class Cryptographer {
public:
    static const std::string ALPHA_KEY;
    static const std::string NUMBER_KEY;

    static std::string encryptVigenere(const std::string& alphakey, const std::string& cleartext) {
        return shiftLetters(alphakey, cleartext, +1);
    }

    static std::string decryptVigenere(const std::string& alphakey, const std::string& ciphertext) {
        return shiftLetters(alphakey, ciphertext, -1);
    }

    static std::string encryptNumber(const std::string& numberkey, const std::string& cleartext) {
        return shiftDigits(numberkey, cleartext, +1);
    }

    static std::string decryptNumber(const std::string& numberkey, const std::string& ciphertext) {
        return shiftDigits(numberkey, ciphertext, -1);
    }

    static std::string encryptCredential(const std::string& cleartext) {
        return encryptNumber(NUMBER_KEY, encryptVigenere(ALPHA_KEY, cleartext));
    }

    static std::string decryptCredential(const std::string& ciphertext) {
        return decryptVigenere(ALPHA_KEY, decryptNumber(NUMBER_KEY, ciphertext));
    }

private:
    static std::string shiftLetters(const std::string& key, const std::string& text, int direction) {
        std::string result;
        result.reserve(text.size());
        std::size_t keyIndex = 0;

        for (char ch : text) {
            if (std::isalpha(static_cast<unsigned char>(ch))) {
                char base = std::isupper(static_cast<unsigned char>(ch)) ? 'A' : 'a';
                int keyShift = std::toupper(static_cast<unsigned char>(key[keyIndex % key.size()])) - 'A';
                int plainOffset = ch - base;
                int shifted = (plainOffset + direction * keyShift + 26) % 26;
                result.push_back(static_cast<char>(base + shifted));
                ++keyIndex;
            } else {
                result.push_back(ch);
            }
        }
        return result;
    }

    static std::string shiftDigits(const std::string& key, const std::string& text, int direction) {
        std::string result;
        result.reserve(text.size());
        std::size_t keyIndex = 0;

        for (char ch : text) {
            if (std::isdigit(static_cast<unsigned char>(ch))) {
                int keyDigit = key[keyIndex % key.size()] - '0';
                int digit = ch - '0';
                int shifted = (digit - direction * keyDigit + 10) % 10;
                result.push_back(static_cast<char>('0' + shifted));
                ++keyIndex;
            } else {
                result.push_back(ch);
            }
        }
        return result;
    }
};

const std::string Cryptographer::ALPHA_KEY = "ARGOSROCK";
const std::string Cryptographer::NUMBER_KEY = "1963";

#endif
