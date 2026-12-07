/**
Programming Exercise 3
File Name: Validation.h
Validation class checks user input for characters
used in SQL injection attacks, whether a password meets the
password rules, and whether a number is a valid signed int.

Changes: 
v2.0: Widened the password policy. Added getPasswordPolicy()
so DefaultPassword could use the same rules.
v3.0: Moved constantTimeEquals() here from main so both the login
flow and PasswordHandler can compare secrets without any leaks.

@author Jack Bertsch
@version 3.0
*/ 
#ifndef VALIDATION_H
#define VALIDATION_H

#include <cctype>
#include <climits>
#include <string>

struct PasswordPolicy {
    int minLength;
    int maxLength;
    bool alphanumericOnly;
    bool requireUpper;
    bool requireLower;
    bool requireDigit;
    std::string description;
};

class Validation {
public:
    static bool containsSqlInjectionChars(const std::string& input) {
        static const std::string sqlChars = "/-;\"";
        return input.find_first_of(sqlChars) != std::string::npos;
    }

    static PasswordPolicy getPasswordPolicy() {
        return PasswordPolicy{
            8, 12, true, true, true, true,
            "8-12 characters, letters A-Z/a-z and digits 0-9 only, "
            "with at least one uppercase letter, one lowercase letter, and one digit."
            };
    }
        
    static bool meetsPasswordPolicy(const std::string& password) {
        PasswordPolicy policy = getPasswordPolicy();
        
        if (static_cast<int>(password.length()) < policy.minLength ||
            static_cast<int>(password.length()) > policy.maxLength) {
            return false;
        }

        bool hasUpper = false;
        bool hasLower = false;
        bool hasDigit = false;

        for (unsigned char ch : password) {
            if (policy.alphanumericOnly && !std::isalnum(ch)) {
                return false;
            }
            if (std::isupper(ch)) hasUpper = true;
            else if (std::islower(ch)) hasLower = true;
            else if (std::isdigit(ch)) hasDigit = true;
        }
        if (policy.requireUpper && !hasUpper) return false;
        if (policy.requireLower && !hasLower) return false;
        if (policy.requireDigit && !hasDigit) return false;
        return true;
    }

    static bool constantTimeEquals(const std::string& a, const std::string& b) {
        std::size_t longer = a.size() > b.size() ? a.size() : b.size();
        volatile unsigned char diff = (a.size() == b.size()) ? 0 : 1;

        for (std::size_t i = 0; i < longer; ++i) {
            unsigned char ca = i < a.size() ? static_cast<unsigned char>(a[i]) : 0;
            unsigned char cb = i < b.size() ? static_cast<unsigned char>(b[i]) : 0;
            diff |= static_cast<unsigned char>(ca ^ cb);
        }
        return diff == 0;
    }

    static bool isValidSignedInt(const std::string& input, int& result) {
        if (input.empty()) {
            return false;
        }

        for (unsigned char ch : input) {
            if (!std::isdigit(ch)) {
                return false;
            }
        }

        long long wideValue = 0;
        for (unsigned char ch : input) {
            wideValue = wideValue * 10 + (ch - '0');
            if (wideValue > static_cast<long long>(INT_MAX) + 1) {
                return false;
            }
        }

        if (wideValue < INT_MIN || wideValue > INT_MAX) {
            return false;
        }

        result = static_cast<int>(wideValue);
        return true;
    }
};

#endif
