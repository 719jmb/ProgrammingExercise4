/**
Programming Exercise 3
File Name: PasswordExceptions.h
Exceptions thrown by the password handling process. They all share one
base class and one generic message, soit is never revealled which rule 
failed. The "Reason" code is for testing and logging so the user doesnt see it.

@author Jack Bertsch
@version 1.0
*/
#ifndef PASSWORD_EXCEPTIONS_H
#define PASSWORD_EXCEPTIONS_H

#include <stdexcept>

class PasswordException : public std::runtime_error {
public:
    enum class Reason {
        PolicyNotMet,        
        EmptyInput,          
        InjectionCharacters, 
        Mismatch,            
        GenerationFailed,    
        EntropyUnavailable  
    };

    explicit PasswordException(Reason reason)
        : std::runtime_error("Password could not be processed."), reason_(reason) {}

    Reason reason() const noexcept { return reason_; }

private:
    Reason reason_;
};


class PasswordPolicyException : public PasswordException {
public:
    using PasswordException::PasswordException;
};


class PasswordValidationException : public PasswordException {
public:
    using PasswordException::PasswordException;
};


class DefaultPasswordException : public PasswordException {
public:
    using PasswordException::PasswordException;
};

#endif
