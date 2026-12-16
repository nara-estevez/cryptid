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


void printResults(Result* results)
{
    for (int i = 0; i < TOTAL_RESULTS; i++)
    {
        Result currentResult = results[i];

        printf("Result %d: Cipher: %s", i, currentResult.cipherName);
        if (currentResult.shift != -1) printf(" Shift: %d", currentResult.shift);
        printf("\nOutput: %s\n\n", currentResult.output);
    }
}

int main()
{
    // test input
    char *code = "Svool, Dliow!";
    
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
