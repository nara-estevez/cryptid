#include <stdbool.h>
#include <stddef.h>

typedef struct result {
    char* output;
    const unsigned char* cipherName;
    int shift; // if needed
    bool valid; // some techniques cant be applied to any string
} Result;

// CHANGE THESE MACROS WHEN ADDING NEW CIPHERS!!!
#define CAESAR_RESULTS 26
#define ATBASH_RESULTS 1
#define BASE64_RESULTS 1
#define TOTAL_RESULTS (CAESAR_RESULTS + ATBASH_RESULTS + BASE64_RESULTS)

static const char base64Alphabet[65] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

void caesarCipher(const char *input, int shift, char* output); // 26
void atbashCipher(const char *input, char *output); // 1
bool base64decode(const char *input, char *output); // 1 or 0
bool bruteForce(const char *input, Result* results);
