#ifndef CRYPTID_DECODER_H
#define CRYPTID_DECODER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// add new ciphers to enum
typedef enum {
    CAESAR,
    ATBASH,
    BASE64,
    RAILFENCE,
    HEXADECIMAL,
    BYTE_AND,
    BYTE_OR,
    BYTE_XOR,
    BYTE_SHIFT,
    AFFINE
} CipherType;

typedef struct result {
    unsigned char* output;
    CipherType type;
    bool valid;
    int score;

    // optional parameters
    union {
        uint8_t shift;
        uint8_t mask;
        struct {
            uint8_t a;
            uint8_t b;
        } affine;
    } params;
} Result;

typedef struct coprimesTableEntry {
    const unsigned int a;
    const unsigned int coprime;
} coprimesTableEntry;

// CHANGE THESE MACROS WHEN ADDING NEW CIPHERS!!!
#define CAESAR_RESULTS 26
#define ATBASH_RESULTS 1
#define BASE64_RESULTS 1
#define RAILFENCE_RESULTS 1
#define HEXADECIMAL_RESULTS 1
#define AND_RESULTS 256
#define OR_RESULTS 256
#define XOR_RESULTS 256
#define BYTESHIFT_RESULTS 256
#define AFFINE_MULTIPLIERS 12
#define AFFINE_OFFSETS 26
#define AFFINE_RESULTS 312

#define TOTAL_RESULTS (CAESAR_RESULTS + ATBASH_RESULTS + BASE64_RESULTS + RAILFENCE_RESULTS + HEXADECIMAL_RESULTS + AND_RESULTS + OR_RESULTS + XOR_RESULTS + BYTESHIFT_RESULTS + AFFINE_RESULTS)

static const char base64Alphabet[65] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static const coprimesTableEntry coprimes26Table[AFFINE_MULTIPLIERS] =
{{1, 1}, {3, 9}, {5, 21},
{7, 15}, {9, 3}, {11, 19},
{15, 7}, {17, 23}, {19, 11},
{21, 5}, {23, 17}, {25, 25}};
static const char alphabetIndex0[27] = "abcdefghijklmnopqrstuvwxyz";

bool bruteForce(const char *input, Result* results);

#endif