/**
Programming Exercise 3
File Name: PasswordHandler.h
PasswordHandler class. It covers the whole password
handling process: it calls Validation for input and policy checks,
Cryptographer to protect and compare the stored value, and
DefaultPassword when a user cannot choose a valid password.
Each check throws its exception when the failure is detected,
and the exception is caught one level up inside this class, where it
becomes a pass or fail, so which rule failed is hidden.

@author Jack Bertsch
@version 1.0
*/
#ifndef PASSWORD_HANDLER_H
#define PASSWORD_HANDLER_H

#include <functional>
#include <iostream>
#include <string>

#include "Cryptographer.h"
#include "DefaultPassword.h"
#include "PasswordExceptions.h"
#include "Validation.h"

class PasswordHandler {
public:
    using PasswordReader = std::function<std::string(const std::string&)>;
    static const int MAX_CREATE_ATTEMPTS = 2;

    static bool verifyLogin(const std::string& entered, const std::string& storedEncrypted) {
        try {
            validateInput(entered);
            enforcePolicy(entered);
            verifyAgainstStored(entered, storedEncrypted);
            return true;
        } catch (const PasswordException&) {
            return false;
        }
    }

    static bool createPassword(const std::string& username, const PasswordReader& readPassword,
                               std::string& encryptedOut) {
        for (int attempt = 1; attempt <= MAX_CREATE_ATTEMPTS; ++attempt) {
            std::string password = readPassword("Choose a password: ");
            try {
                validateInput(password);
                enforcePolicy(password);
                encryptedOut = Cryptographer::encryptCredential(password);
                std::cout << "Account created.\n";
                return true;
            } catch (const PasswordException&) {
                if (attempt < MAX_CREATE_ATTEMPTS) {
                    std::cout << "That password does not meet the policy: "
                              << Validation::getPasswordPolicy().description << "\n";
                }
            }
        }

        try {
            encryptedOut = Cryptographer::encryptCredential(DefaultPassword::generate());
            DefaultPassword::notifyUser(username);
            return true;
        } catch (const DefaultPasswordException&) {
            return false;
        }
    }

    static void validateInput(const std::string& password) {
        if (password.empty()) {
            throw PasswordValidationException(PasswordException::Reason::EmptyInput);
        }
        if (Validation::containsSqlInjectionChars(password)) {
            throw PasswordValidationException(PasswordException::Reason::InjectionCharacters);
        }
    }

    static void enforcePolicy(const std::string& password) {
        if (!Validation::meetsPasswordPolicy(password)) {
            throw PasswordPolicyException(PasswordException::Reason::PolicyNotMet);
        }
    }

    static void verifyAgainstStored(const std::string& entered, const std::string& storedEncrypted) {
        bool byEncrypt = Validation::constantTimeEquals(Cryptographer::encryptCredential(entered), storedEncrypted);
        bool byDecrypt = Validation::constantTimeEquals(Cryptographer::decryptCredential(storedEncrypted), entered);
        if (!(byEncrypt & byDecrypt)) {
            throw PasswordValidationException(PasswordException::Reason::Mismatch);
        }
    }
};

#endif
