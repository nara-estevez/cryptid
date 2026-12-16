#include <stdbool.h>

typedef struct result {
    char* output;
    const char* cipherName;
    int shift; // if needed
} Result;

// CHANGE THESE MACROS WHEN ADDING NEW CIPHERS!!!
#define CAESAR_RESULTS 26
#define ATBASH_RESULTS 1
#define TOTAL_RESULTS (CAESAR_RESULTS + ATBASH_RESULTS)

void caesarCipher(char *code, int shift, char* output); // 26
void atbashCipher(char *code, char *output); // 1
bool bruteForce(char *code, Result* results);
