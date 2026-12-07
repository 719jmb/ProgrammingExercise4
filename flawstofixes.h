/**
Programming Exercise - Programming Flaws & Peer Code Review
File Name: flawstofixes.h
Shows one flaw from the Seven Pernicious Kingdoms. 
I chose Buffer Overflow. storeUsernameFlawed() copies an untrusted 
username into a fixed-size buffer without checking its length. 
The bounds-checked write throws std::out_of_range, which is caught and 
turned into a plain fail. storeUsernameFixed() validates the username 
before it is used, so the overflow can never happen.

@author Jack Bertsch
@version 1.0
*/
#ifndef FLAWS_TO_FIXES_H
#define FLAWS_TO_FIXES_H

#include <array>
#include <cctype>
#include <stdexcept>
#include <string>

class flawstofixes {
public:
    static const std::size_t BUFFER_SIZE = 16; 

    static bool storeUsernameFlawed(const std::string& input, std::string& usernameOut) {
        try {
            std::array<char, BUFFER_SIZE> buf{};
            for (std::size_t i = 0; i < input.size(); ++i) {
                buf.at(i) = input[i];              
            }
            buf.at(input.size()) = '\0';
            usernameOut = buf.data();
            return true;
        } catch (const std::out_of_range&) {
            usernameOut.clear();                   
            return false;
        }
    }

    static bool storeUsernameFixed(const std::string& input, std::string& usernameOut) {
        if (!isValidUsername(input)) {
            usernameOut.clear();
            return false;
        }
        usernameOut = input;
        return true;
    }

private:
    static bool isValidUsername(const std::string& input) {
        if (input.empty() || input.size() >= BUFFER_SIZE) {
            return false;
        }
        for (unsigned char ch : input) {
            if (!std::isalnum(ch) && ch != '_') {
                return false;
            }
        }
        return true;
    }
};

#endif
