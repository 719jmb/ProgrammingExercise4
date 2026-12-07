/**
Programming Exercise 3
File Name: main.cpp
Login Module with Input Validation and Type Checking. Builds the
credential database, writes it to a text file, then runs a console
login flow, followed by a 10-digit MFA token checked with Validation's
Integer Overflow check. Every failure is reported with the same generic
message so nothing about why an attempt failed is ever leaked.

Changes:
v2.0: buildUserDatabase() encrypts every stored
record with Cryptographer, authenticate() checks the
encrypt and decrypt directions; createAccount(), and
DefaultPassword were added.
v3.0: Password handling was moved into PasswordHandler.
authenticate() now finds the user record in constant time and hands
the password check to PasswordHandler::verifyLogin(); createAccount()
hands password selection to PasswordHandler::createPassword().
constantTimeEquals() moved to Validation. readHiddenLine() caps input
length and ignores arrow/function-key codes.
v4.0: Username checks now go through flawstofixes::storeUsernameFixed(),
which validates length and characters before a username is used, in
both authenticate() and createAccount(). writeDatabaseToFile() now
checks every write and the final close, and returns false if any of
them fail (code review change from Joseph Evans).

@author Jack Bertsch
@version 4.0
*/
#include <conio.h>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

#include "Cryptographer.h"
#include "flawstofixes.h"
#include "PasswordHandler.h"
#include "Validation.h"

struct UserRecord {
    std::string username;
    std::string password;
};

namespace {

const std::string CREDENTIALS_FILE = "credentials.txt";
const int MAX_ATTEMPTS = 3;
const std::size_t MAX_HIDDEN_INPUT = 64;

std::vector<UserRecord> buildUserDatabase() {
    std::vector<UserRecord> db = {
        {"scientist", "Neutron7x"},
        {"engineer",  "Bridge42z"},
        {"security",  "Cipher99a"}
    };
    for (auto& record : db) {
        record.username = Cryptographer::encryptCredential(record.username);
        record.password = Cryptographer::encryptCredential(record.password);
    }
    return db;
}

bool writeDatabaseToFile(const std::vector<UserRecord>& db, const std::string& filename) {
    std::ofstream out(filename, std::ios::trunc);
    if (!out.is_open()) {
        return false;
    }
    for (const auto& record : db) {
        out << record.username << "," << record.password << "\n";
        if (!out) {
            return false;
        }
    }
    out.close();
    return !out.fail();
}

bool loadDatabaseFromFile(std::vector<UserRecord>& db, const std::string& filename) {
    std::ifstream in(filename);
    if (!in.is_open()) {
        return false;
    }

    db.clear();
    std::string line;
    while (std::getline(in, line)) {
        if (line.empty()) continue;
        std::size_t commaPos = line.find(',');
        if (commaPos == std::string::npos) continue;
        db.push_back({line.substr(0, commaPos), line.substr(commaPos + 1)});
    }
    return true;
}

std::string readLine(const std::string& prompt) {
    std::cout << prompt;
    std::string value;
    std::getline(std::cin, value);
    return value;
}

std::string readHiddenLine(const std::string& prompt) {
    std::cout << prompt;
    std::string value;
    char ch;

    while ((ch = static_cast<char>(_getch())) != '\r') {
        if (ch == '\0' || ch == static_cast<char>(0xE0)) {
            _getch();  
            continue;
        }
        if (ch == '\b') {
            if (!value.empty()) {
                value.pop_back();
                std::cout << "\b \b";
            }
            continue;
        }
        if (value.size() >= MAX_HIDDEN_INPUT) {
            continue;
        }
        value.push_back(ch);
        std::cout << '*';
    }
    std::cout << std::endl;
    return value;
}

bool authenticate(const std::vector<UserRecord>& db,
                  const std::string& username,
                  const std::string& password,
                  std::string& matchedUsername) {
    static const UserRecord dummy = {"", Cryptographer::encryptCredential("Unused0Pw")};
    const UserRecord* match = &dummy;
    bool userFound = false;
    std::string checkedUsername;
    bool usernameClean = flawstofixes::storeUsernameFixed(username, checkedUsername);
    std::string encUsername = Cryptographer::encryptCredential(username);

    for (const auto& record : db) {
        bool sameUser = Validation::constantTimeEquals(encUsername, record.username) &
                        Validation::constantTimeEquals(Cryptographer::decryptCredential(record.username), username);
        if (sameUser) {
            match = &record;
            userFound = true;
        }
    }

    bool passwordOk = PasswordHandler::verifyLogin(password, match->password);
    if (usernameClean && userFound && passwordOk) {
        matchedUsername = username;
        return true;
    }
    return false;
}

bool validateMfaToken(const std::string& tokenInput, int& tokenOut) {
    if (tokenInput.length() != 10) {
        return false;
    }
    return Validation::isValidSignedInt(tokenInput, tokenOut);
}

void printGenericFailure() {
    std::cout << "Login failed. Please check your credentials and try again.\n";
}

void printAccountFailure() {
    std::cout << "The account could not be created. Please try again.\n";
}

bool runLogin(std::vector<UserRecord>& database) {
    for (int attempt = 1; attempt <= MAX_ATTEMPTS; ++attempt) {
        std::string username = readLine("Username: ");
        std::string password = readHiddenLine("Password: ");

        std::string authenticatedUser;
        if (!authenticate(database, username, password, authenticatedUser)) {
            printGenericFailure();
            continue;
        }

        std::string mfaInput = readLine("Enter your 10-digit MFA token: ");
        int mfaToken = 0;
        if (!validateMfaToken(mfaInput, mfaToken)) {
            printGenericFailure();
            continue;
        }

        std::cout << "\nWelcome, " << authenticatedUser << "!\n";
        return true;
    }
    std::cout << "\nToo many failed attempts. Exiting.\n";
    return false;
}

void createAccount(std::vector<UserRecord>& database) {
    std::string username;
    if (!flawstofixes::storeUsernameFixed(readLine("Choose a username: "), username)) {
        printAccountFailure();
        return;
    }

    std::string encUsername = Cryptographer::encryptCredential(username);
    for (const auto& record : database) {
        if (Validation::constantTimeEquals(encUsername, record.username)) {
            printAccountFailure();
            return;
        }
    }

    std::string encPassword;
    if (!PasswordHandler::createPassword(username, readHiddenLine, encPassword)) {
        printAccountFailure();
        return;
    }
    database.push_back({encUsername, encPassword});
    writeDatabaseToFile(database, CREDENTIALS_FILE);
}
}

int main() {
    std::cout << "===================================\n";
    std::cout << " CEN 4078 - Secure Login Module\n";
    std::cout << "===================================\n\n";

    std::vector<UserRecord> database;
    if (!loadDatabaseFromFile(database, CREDENTIALS_FILE)) {
        database = buildUserDatabase();
        if (!writeDatabaseToFile(database, CREDENTIALS_FILE)) {
            std::cerr << "Fatal error: unable to initialize the credential store.\n";
            return 1;
        }
    }

    while (true) {
        std::string choice = readLine("\n1) Log in\n2) Create a new account\n3) Exit\nChoose an option: ");
        if (choice == "1") {
            return runLogin(database) ? 0 : 1;
        } else if (choice == "2") {
            createAccount(database);
        } else if (choice == "3") {
            return 0;
        } else {
            std::cout << "Please enter 1, 2, or 3.\n";
        }
    }
}


