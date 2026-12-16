#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include "cracker.h"

/*
* for all ciphers in this file, the output string has to be malloced before the call
* limitations: all ciphers assume english 26 letter alphabet
*/

void caesarCipher(char *code, int shift, char* output)
{
    size_t i;
    for (i = 0; code[i] != '\0'; i++)
    {
        char codeIterator = code[i];
        
        // lowercase and uppercase, symbols stay the same
        if (codeIterator >= 'a' && codeIterator <= 'z')
            output[i] = ((codeIterator - 'a' + shift) % 26) + 'a';
        else if (codeIterator >= 'A' && codeIterator <= 'Z')
            output[i] = ((codeIterator - 'A' + shift) % 26) + 'A';
        else
            output[i] = codeIterator;
    }
    output[i] = '\0';
}


void atbashCipher(char *code, char *output)
{
    size_t i;
    for (i = 0; code[i] != '\0'; i++)
    {
        char codeIterator = code[i];

        // z - character = transposed
        // effectively its doing 25 - character
        if (codeIterator >= 'a' && codeIterator <= 'z')
            output[i] = 'z' - (codeIterator - 'a');
        else if (codeIterator >= 'A' && codeIterator <= 'Z')
            output[i] = 'Z' - (codeIterator - 'A');
        else
            output[i] = codeIterator;
    }
    output[i] = '\0';
}


bool bruteForce(char *code, Result* results)
{
    // output is the decoded string + '\0'
    size_t bufferSize = strlen(code) + 1;
    // initialize results
    for (int i = 0; i < TOTAL_RESULTS; i++)
        results[i] = (Result){0};

    // caesar 26
    for (int shift = 0; shift < CAESAR_RESULTS; shift++)
    {
        Result* result = &results[shift];
        result->cipherName = "caesar";
        result->shift = shift;
        result->output = malloc(bufferSize);

        if (!result->output)
            return false;
        caesarCipher(code, shift, result->output);
    }

    // atbash 1
    Result* atbash = &results[CAESAR_RESULTS];
    atbash->cipherName = "atbash";
    atbash->shift = -1; // no shift
    atbash->output = malloc(bufferSize);

    if (!atbash->output)
        return false;
    atbashCipher(code, atbash->output);

    // ...

    return true;
}
