/**
Programming Exercise 3
File Name: DefaultPassword.h
DefaultPassword class. When a user fails to create a valid password
within the allowed attempts, it generates a random password that
satisfies the policy, and lets the user know their password was reset
to a default without showing it.

Changes:
v2.0: generate() now gets every character straight from
std::random_device instead of a MT seeded once, makes a
set number of attempts instead of looping forever, and throws
DefaultPasswordException when a failure is detected.

@author Jack Bertsch
@version 2.0
*/
#ifndef DEFAULT_PASSWORD_H
#define DEFAULT_PASSWORD_H

#include <algorithm>
#include <exception>
#include <iostream>
#include <random>
#include <string>

#include "PasswordExceptions.h"
#include "Validation.h"

class DefaultPassword {
public:
    static const int MAX_GENERATION_ATTEMPTS = 5;

    static std::string generate() {
        try {
            std::random_device rd;
            for (int attempt = 0; attempt < MAX_GENERATION_ATTEMPTS; ++attempt) {
                std::string candidate = buildCandidate(rd);
                if (Validation::meetsPasswordPolicy(candidate)) {
                    return candidate;
                }
            }
        } catch (const DefaultPasswordException&) {
            throw;
        } catch (const std::exception&) {
            throw DefaultPasswordException(PasswordException::Reason::EntropyUnavailable);
        }
        throw DefaultPasswordException(PasswordException::Reason::GenerationFailed);
    }

    static void notifyUser(const std::string& username) {
        std::cout << "\nWe could not accept a password you entered within the allowed attempts.\n";
        std::cout << "Your password for '" << username << "' has been set to a secure default.\n";
        std::cout << "It will be sent to the email on file.\n";
    }

private:
    static char pick(const std::string& pool, std::random_device& rd) {
        return pool[std::uniform_int_distribution<std::size_t>(0, pool.size() - 1)(rd)];
    }

    static std::string buildCandidate(std::random_device& rd) {
        static const std::string uppers = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        static const std::string lowers = "abcdefghijklmnopqrstuvwxyz";
        static const std::string digits = "0123456789";
        static const std::string all = uppers + lowers + digits;

        PasswordPolicy policy = Validation::getPasswordPolicy();
        int length = std::uniform_int_distribution<int>(policy.minLength, policy.maxLength)(rd);

        std::string candidate{pick(uppers, rd), pick(lowers, rd), pick(digits, rd)};
        while (static_cast<int>(candidate.size()) < length) {
            candidate.push_back(pick(all, rd));
        }
        std::shuffle(candidate.begin(), candidate.end(), rd);
        return candidate;
    }
};

#endif
