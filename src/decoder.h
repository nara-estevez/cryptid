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
    AFFINE,
    BACON
} CipherType;

typedef struct result {
    unsigned char* output;
    CipherType type;
    bool valid;
    double score;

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

typedef enum {
    BACON_ALPHABET_26_DIRECT = 0,   // 0..25
    BACON_ALPHABET_24_CLASSIC = 1,  // 24 letter (I=J, U=V)
    BACON_ALPHABET_26_DISTINCT = 2  // Distinct 26-letter table (0..25 -> 'a'..'z')
} BaconAlphabet;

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
#define BACON_RESULTS 6

#define TOTAL_RESULTS (CAESAR_RESULTS + ATBASH_RESULTS + BASE64_RESULTS + RAILFENCE_RESULTS + HEXADECIMAL_RESULTS + AND_RESULTS + OR_RESULTS + XOR_RESULTS + BYTESHIFT_RESULTS + AFFINE_RESULTS + BACON_RESULTS)

static const char base64Alphabet[65] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static const coprimesTableEntry coprimes26Table[AFFINE_MULTIPLIERS] =
{{1, 1}, {3, 9}, {5, 21},
{7, 15}, {9, 3}, {11, 19},
{15, 7}, {17, 23}, {19, 11},
{21, 5}, {23, 17}, {25, 25}};
static const char alphabetIndex0[27] = "abcdefghijklmnopqrstuvwxyz";

static const unsigned char BACON_TABLE_24_CLASSIC[32] = {
    'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h',
    'i', 'k', 'l', 'm', 'n', 'o', 'p', 'q',
    'r', 's', 't', 'u', 'w', 'x', 'y', 'z', 
    0,   0,   0,   0,   0,   0,   0,   0
};

static const unsigned char BACON_TABLE_26_DISTINCT[32] = {
    'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h',
    'i', 'j', 'k', 'l', 'm', 'n', 'o', 'p', 
    'q', 'r', 's', 't', 'u', 'v', 'w', 'x', 
    'y', 'z', 0,   0,   0,   0,   0,   0
};

bool bruteForce(const char *input, Result* results);

#endif