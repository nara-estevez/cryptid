#include <stdio.h>
#include <stdlib.h>
#include "decoder.h"
#include "evaluator.h"


#define SCORE_THRESHOLD 1.0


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
    [BASE64] = "base64", // test input ZW5jb2RpbmcgYW5kIGRlY29kaW5n
    [RAILFENCE] = "railfence",
    [HEXADECIMAL] = "hexadecimal",
    [BYTE_AND] = "AND",
    [BYTE_OR] = "OR",
    [BYTE_XOR] = "XOR",
    [BYTE_SHIFT] = "byteshift",
    [AFFINE] = "affine",
    [BACON] = "bacon"
};

void printResults(const Result* results)
{
    for (int i = 0; i < TOTAL_RESULTS; i++)
    {
        Result currentResult = results[i];

        // filter results so we dont print >1000 garbage answers
        if (currentResult.score < SCORE_THRESHOLD) continue;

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
            case BACON:
                break;
        }

        if (!currentResult.valid) printf("\nCould not decode\n\n");
        else {
            printf("\nOutput: %s\n", currentResult.output);

            printf("Evaluator score: %lf\n\n", currentResult.score);
        }
    }
}

int main(int argc, char* argv[])
{
    const char *code;
    if (argc > 1) code = argv[1];
    else 
    {
        fprintf(stderr, "Usage: ./cryptid [ENCODED STRING]");
        return EXIT_FAILURE;
    }
    
    Result* results = malloc(TOTAL_RESULTS * sizeof(*results));
    if (!results) return EXIT_FAILURE;

    if (!bruteForce(code, results))
    {
        cleanResults(results);
        return EXIT_FAILURE;
    }

    if (!evaluateResults(results))
    {
        fprintf(stderr, "Could not load data/words.txt for scoring.\n");
        cleanResults(results);
        return EXIT_FAILURE;
    }

    printResults(results);
    
    // cleanup
    cleanResults(results);

    return EXIT_SUCCESS;
}
