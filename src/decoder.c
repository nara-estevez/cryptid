#include <ctype.h>
#include <iso646.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "decoder.h"

/*
* for all ciphers in this file, the output string has to be malloced before the call
* limitations: all ciphers assume english 26 letter alphabet
*/

void caesarCipher(const char *input, int shift, unsigned char* output)
{
    size_t i;
    for (i = 0; input[i] != '\0'; i++)
    {
        char inputIterator = input[i];
        
        // lowercase and uppercase, symbols stay the same
        if (inputIterator >= 'a' && inputIterator <= 'z')
            output[i] = ((inputIterator - 'a' + shift) % 26) + 'a';
        else if (inputIterator >= 'A' && inputIterator <= 'Z')
            output[i] = ((inputIterator - 'A' + shift) % 26) + 'A';
        else
            output[i] = inputIterator;
    }
    output[i] = '\0';
}


void atbashCipher(const char *input, unsigned char *output)
{
    size_t i;
    for (i = 0; input[i] != '\0'; i++)
    {
        char inputIterator = input[i];

        // z - character = transposed
        // effectively its doing 25 - character
        if (inputIterator >= 'a' && inputIterator <= 'z')
            output[i] = 'z' - (inputIterator - 'a');
        else if (inputIterator >= 'A' && inputIterator <= 'Z')
            output[i] = 'Z' - (inputIterator - 'A');
        else
            output[i] = inputIterator;
    }
    output[i] = '\0';
}


int findBase64Value(char character)
{
    for (int index = 0; index < 64; index++) if (base64Alphabet[index] == character) return index;
    return -1;
}


bool base64decode(const char *input, unsigned char *output)
{
    const size_t inputLength = strlen(input);

    // CHECKS
    // check if input has length % 4 = 0, otherwise it cant be base64
    if (inputLength % 4 != 0) return false;
    
    for (size_t i = 0; i < inputLength; i++) {
        // check if theres a '=' in the middle of the string -> not base64
        if (input[i] == '=' && (input[i + 1] != '=' && input[i + 1] != '\0')) return false;

        // check that theres at most 2 = signs together -> otherwise not base64
        if (i > 0)
            if (input[i - 1] == '=' && input[i] == '=' && input[i + 1] == '=') return false;
    }

    // DECODING
    size_t outputIndex = 0;
    // decode in blocks of 4
    for (size_t i = 0; i < inputLength; i += 4)
    {
        int block1 = findBase64Value(input[i]);
        int block2 = findBase64Value(input[i + 1]);
        // last 2 blocks may be padding -> write as 0 and check later
        int block3 = input[i + 2] == '=' ? 0 : findBase64Value(input[i + 2]);
        int block4 = input[i + 3] == '=' ? 0 : findBase64Value(input[i + 3]);

        // if character isnt recognized -> not base64
        if (block1 == -1 || block2 == -1 || block3 == -1 || block4 == -1) return false;

        // put blocks together 6 by 6 (all of them shifted and then OR)
        uint32_t blocks = ((uint32_t) block1 << 18) | ((uint32_t) block2 << 12) |
                            ((uint32_t) block3 << 6) | (uint32_t) block4;

        // take 1 byte every 8 bits
        output[outputIndex++] = (blocks >> 16) & 0xFF;
        if (input[i + 2] != '=') output[outputIndex++] = (blocks >> 8) & 0xFF;
        if (input[i + 3] != '=') output[outputIndex++] = blocks & 0xFF;
    }

    output[outputIndex] = '\0';
    return true;
}


bool railFenceDecode(const char *input, unsigned char *output)
{
    size_t railCount = 1;
    size_t length = 0;
    for (size_t i = 0; input[i] != '\0'; i++) 
    {
        if (input[i] == ' ') railCount++;
        else length++;
    }

    if (railCount == 1) 
    {
        memcpy(output, input, length + 1);
        return true;
    }
    if (railCount > length) return false;

    size_t cycle = 2 * (railCount - 1);
    // for every rail, put the character in the corresponding position in output
    for (size_t rail = 0; rail < railCount; rail++) 
    {
        size_t index = rail; // initial index = rail number
        size_t step = cycle - (2 * rail); // how much the index increases
        if (step == 0) step = cycle; // bottom rail has step = 0 -> fix edge case

        while (index < length) 
        {
            // if we end rail prematurely -> input not valid
            if (*input == ' ' || *input == '\0') return false;
            output[index] = *input++;
            index += step;
            
            // even number of rails = inside rails alternate step
            if (step != cycle) step = cycle - step;
        }
        // rail is expected to end -> if not then input is not valid
        if (rail + 1 < railCount && *input++ != ' ') return false;
    }

    output[length] = '\0';
    return true;
}


bool hexadecimalDecode(const char *input, unsigned char *output)
{
    size_t outputIndex = 0;
    char hexByte[3];
    size_t hexByteIndex = 0;
    for (size_t index = 0; input[index] != '\0'; index++)
    {
        // check if its a hex value or a space: otherwise not valid
        if(isxdigit((unsigned char) input[index])) hexByte[hexByteIndex++] = input[index];
        else if (input[index] != ' ') {
            output[outputIndex] = '\0';
            return false;
        }

        // we have the full byte -> convert to char
        if (hexByteIndex == 2)
        {
            hexByte[2] = '\0';
            hexByteIndex = 0;
            long hexCharacter = strtol(hexByte, NULL, 16);

            // if the byte is  not a printable character: false
            if (hexCharacter < 32 || hexCharacter > 126) return false;
            else output[outputIndex++] = (unsigned char) hexCharacter;
        }
    }
    output[outputIndex] = '\0';
    if (hexByteIndex > 0) return false; // we have hanging characters -> definitely not valid
    if (outputIndex == 0) return false; // if the string is blank reject it
    return true;
}


void byteANDDecode(const char *input, uint8_t mask, unsigned char *output)
{
    size_t index;
    for (index = 0; input[index] != '\0'; index++)
    {
        output[index] = (unsigned char) input[index] & mask;
    }
    output[index] = '\0';
}


void byteORDecode(const char *input, uint8_t mask, unsigned char *output)
{
    size_t index;
    for (index = 0; input[index] != '\0'; index++)
    {
        output[index] = (unsigned char) input[index] | mask;
    }
    output[index] = '\0';
}


void byteXORDecode(const char *input, uint8_t mask, unsigned char *output)
{
    size_t index;
    for (index = 0; input[index] != '\0'; index++)
    {
        output[index] = (unsigned char) input[index] ^ mask;
    }
    output[index] = '\0';
}


void byteShiftDecode(const char *input, uint8_t shift, unsigned char *output)
{
    size_t index;
    for (index = 0; input[index] != '\0'; index++)
    {
        output[index] = (unsigned char) (input[index] + shift);
    }
    output[index] = '\0';
}


// a * x + b (mod 26)
// where a is coprime with 26
bool affineCipherDecode(const char *input, const unsigned int a, const int b, unsigned char *output)
{
    // check that a is coprime with 26
    int aInverse;
    for (size_t i = 0; i < AFFINE_MULTIPLIERS; i++) {
        if (coprimes26Table[i].a == a) {
            aInverse = coprimes26Table[i].coprime;
            break;
        }
        if (i == AFFINE_MULTIPLIERS - 1) return false;
    }

    size_t index = 0;
    for (index = 0; input[index] != '\0'; index++)
    {
        char inputChar = tolower((unsigned char) input[index]);
        if (inputChar < 'a' || inputChar > 'z')
        {
            output[index] = inputChar;
            continue; // if its not a letter dont do the conversion
        }

        int inputCharValue = inputChar - 'a';
        int decoded = ((aInverse * (inputCharValue - b)) % 26 + 26) % 26;
        output[index] = alphabetIndex0[decoded];
    }
    output[index] = '\0';
    return true;
}


static unsigned char mapBaconValue(uint8_t value, BaconAlphabet alphabet)
{
    if (value >= 32) return 0;

    switch (alphabet) {
        case BACON_ALPHABET_26_DIRECT:
            return (value < 26) ? (unsigned char)('a' + value) : 0;

        case BACON_ALPHABET_24_CLASSIC:
            return BACON_TABLE_24_CLASSIC[value];

        case BACON_ALPHABET_26_DISTINCT:
            return BACON_TABLE_26_DISTINCT[value];

        default:
            return 0;
    }
}


// only accepts strings with 2 different symbols and length of 0 mod 5
// bool flag covers both possibilities (A = 0, B = 1 or A = 1, B = 0)
bool baconCipherDecode(const char *input, const bool firstSymbolIs0, BaconAlphabet alphabet, unsigned char *output)
{
    // check that the input has 2 total different symbols -> else false
    // check that the input is length 0 mod 5
    // save first symbol as reference for 0
    // for every 5 symbols convert to binary -> result + 'a' gives the char

    size_t index = 0;
    char symbols[2] = {input[0], '\0'};
    for (index = 0; input[index] != '\0'; index++)
    {
        // check that the current char is in symbols[]
        if (input[index] != symbols[0])
        {
            if (symbols[1] == '\0') symbols[1] = input[index];
            else if (input[index] != symbols[1]) return false;
        }
    }
    if (index % 5 != 0 || symbols[1] == '\0') return false;

    char referenceZero = (firstSymbolIs0 ? symbols[0] : symbols[1]);
    for (index = 0; input[index] != '\0'; index += 5)
    {
        // compare each char with the reference and OR the bits together
        // 1 -> 10000
        // 1 ->  1000
        // 0 ->   000
        // 1 ->    10
        // 1 ->     1
        uint8_t value =
            (uint8_t) ((input[index] == referenceZero ? 0 : 1) << 4) |
            (uint8_t) ((input[index + 1] == referenceZero ? 0 : 1) << 3) |
            (uint8_t) ((input[index + 2] == referenceZero ? 0 : 1) << 2) |
            (uint8_t) ((input[index + 3] == referenceZero ? 0 : 1) << 1) |
            (uint8_t) ((input[index + 4] == referenceZero ? 0 : 1));

        unsigned char decoded = mapBaconValue(value, alphabet);
        if (decoded == 0) return false;

        output[index / 5] = decoded;
    }
    output[index / 5] = '\0';
    return true;
}


bool bruteForce(const char *input, Result* results)
{
    // output is the decoded string + '\0'
    size_t bufferSize = strlen(input) + 1;
    // initialize results
    for (int i = 0; i < TOTAL_RESULTS; i++)
        results[i] = (Result){0};

    size_t cumulativeIndex = 0;

    // caesar 26
    for (int shift = 0; shift < CAESAR_RESULTS; shift++)
    {
        Result* result = &results[shift];
        result->type = CAESAR;
        result->params.shift = shift;
        result->valid = true;
        result->output = malloc(bufferSize);

        if (!result->output)
            return false;
        caesarCipher(input, shift, result->output);
    }
    cumulativeIndex += CAESAR_RESULTS;

    // atbash 1
    Result* atbash = &results[cumulativeIndex];
    atbash->type = ATBASH;
    atbash->valid = true;
    atbash->output = malloc(bufferSize);
    if (!atbash->output)return false;

    atbashCipher(input, atbash->output);
    cumulativeIndex++;

    // base64 1 or 0
    Result* base64 = &results[cumulativeIndex];
    base64->type = BASE64;
    base64->output = malloc(bufferSize); // can lead to unused memory 
    if (!base64->output) return false;

    base64->valid = base64decode(input, base64->output);
    cumulativeIndex++;

    // railfence 1 or 0
    Result* railfence = &results[cumulativeIndex];
    railfence->type = RAILFENCE;
    railfence->output = malloc(bufferSize);
    if (!railfence->output) return false;

    railfence->valid = railFenceDecode(input, railfence->output);
    cumulativeIndex++;

    // hexadecimal 1 or 0
    Result* hexadecimal = &results[cumulativeIndex];
    hexadecimal->type = HEXADECIMAL;
    hexadecimal->output = malloc(bufferSize);
    if (!hexadecimal->output) return false;

    hexadecimal->valid = hexadecimalDecode(input, hexadecimal->output);
    cumulativeIndex++;

    // and 256
    uint8_t mask = 255;
    do {
        mask++;
        Result* result = &results[cumulativeIndex + mask];
        result->type = BYTE_AND;
        result->params.mask = mask;
        result->valid = true;
        result->output = malloc(bufferSize);

        if (!result->output)
            return false;
        byteANDDecode(input, mask, result->output);
    } while (mask != AND_RESULTS - 1);
    cumulativeIndex += AND_RESULTS;

    // or 256
    do {
        mask++;
        Result* result = &results[cumulativeIndex + mask];
        result->type = BYTE_OR;
        result->params.mask = mask;
        result->valid = true;
        result->output = malloc(bufferSize);

        if (!result->output)
            return false;
        byteORDecode(input, mask, result->output);
    } while(mask != OR_RESULTS - 1);
    cumulativeIndex += OR_RESULTS;

    // xor 256
    do {
        mask++;
        Result* result = &results[cumulativeIndex + mask];
        result->type = BYTE_XOR;
        result->params.mask = mask;
        result->valid = true;
        result->output = malloc(bufferSize);

        if (!result->output)
            return false;
        byteXORDecode(input, mask, result->output);
    } while(mask != XOR_RESULTS - 1);
    cumulativeIndex += XOR_RESULTS;

    uint8_t shift = 255;
    // byteshift 256
    do {
        shift++;
        Result* result = &results[cumulativeIndex + shift];
        result->type = BYTE_SHIFT;
        result->params.shift = shift;
        result->valid = true;
        result->output = malloc(bufferSize);

        if (!result->output)
            return false;
        byteShiftDecode(input, shift, result->output);
    } while(shift != BYTESHIFT_RESULTS - 1);
    cumulativeIndex += BYTESHIFT_RESULTS;

    // affine 312
    for (size_t i = 0; i < AFFINE_MULTIPLIERS; i++)
    {
        uint8_t a = coprimes26Table[i].a;
        for (uint8_t b = 0; b < AFFINE_OFFSETS; b++)
        {
            Result* result = &results[cumulativeIndex++];
            result->type = AFFINE;
            result->params.affine.a = a;
            result->params.affine.b = b;
            result->output = malloc(bufferSize);
            if (!result->output) return false;

            result->valid = affineCipherDecode(input, a, b, result->output);
        }
    }

    // bacon 6 (2 for each alphabet mapping)
    for (size_t i = 0; i < 3; i++)
    {
        for (size_t j = 0; j < 2; j++)
        {
            Result* result = &results[cumulativeIndex++];
            result->type = BACON;
            result->output = malloc(bufferSize); // definitely more memory than needed
            if (!result->output) return false;

            BaconAlphabet alphabet;
            switch (i) {
                case 0:
                    alphabet = BACON_ALPHABET_24_CLASSIC;
                    break;
                case 1:
                    alphabet = BACON_ALPHABET_26_DIRECT;
                    break;
                case 2:
                    alphabet = BACON_ALPHABET_26_DISTINCT;
                    break;
            }
            result->valid = baconCipherDecode(input, (j == 0 ? false : true), alphabet, result->output);
        }
    }

    return true;
}
