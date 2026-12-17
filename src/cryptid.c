#include <stdio.h>
#include <stdlib.h>
#include "cracker.h"


// cleans results array
void cleanResults(Result* results)
{
    if (!results) return;

    for (int i = 0; i < TOTAL_RESULTS; i++) free(results[i].output);
    free(results);
}


// relates enum to cipher names
static const char* const cipherNames[] = {
    [CAESAR] = "caesar",
    [ATBASH] = "atbash",
    [BASE64] = "base64",
    [RAILFENCE] = "railfence",
    [HEXADECIMAL] = "hexadecimal",
    [BYTE_AND] = "AND",
    [BYTE_OR] = "OR",
    [BYTE_XOR] = "XOR",
    [BYTE_SHIFT] = "byteshift",
    [AFFINE] = "affine",
};

void printResults(const Result* results)
{
    for (int i = 0; i < TOTAL_RESULTS; i++)
    {
        Result currentResult = results[i];

        printf("Result %d: Cipher: %s", i, cipherNames[currentResult.type]);
        switch (currentResult.type)
        {
            case CAESAR:
            case BYTE_SHIFT:
                printf(" Shift: %d", currentResult.params.shift);
                break;
            case BYTE_AND:
            case BYTE_OR:
            case BYTE_XOR:
                printf(" Mask: %d", currentResult.params.mask);
                break;
            case AFFINE:
                printf(" a: %d b: %d", currentResult.params.affine.a,
                       currentResult.params.affine.b);
                break;
            case ATBASH:
            case BASE64:
            case RAILFENCE:
            case HEXADECIMAL:
                break;
        }

        if (!currentResult.valid) printf("\nCould not decode\n\n");
        else printf("\nOutput: %s\n\n", currentResult.output);
    }
}

int main(int argc, char* argv[])
{
    const char *code;
    if (argc > 1) code = argv[1];
    else code = "ZW5jb2RpbmcgYW5kIGRlY29kaW5n"; // test input
    
    Result* results = malloc(TOTAL_RESULTS * sizeof(*results));

    if (!results) return EXIT_FAILURE;

    if (!bruteForce(code, results))
    {
        cleanResults(results);
        return EXIT_FAILURE;
    }

    printResults(results);
    cleanResults(results);

    return EXIT_SUCCESS;
}
