#include <math.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include "evaluator.h"
#include "decoder.h"
#include <stdlib.h>


// iterates through the siblings of the current child
static TrieNode* findChild(TrieNode* node, unsigned char byte)
{
    for (TrieNode* child = node->children; child; child = child->nextSibling) {
        if (child->value == byte) return child;
    }
    return NULL;
}


bool insert(TrieNode* root, const char* key)
{
    if (!root || !key) return false;

    while (*key)
    {
        unsigned char byte = (unsigned char) *key++;
        TrieNode* child = findChild(root, byte);
        // if next character isnt in this path (no child) -> create a child and add it
        if (!child)
        {
            child = malloc(sizeof(*child));
            if (!child) return false;

            *child = (TrieNode){.value = byte, .nextSibling = root->children};
            root->children = child;
        }
        root = child; // move down the tree
    }
    // mark branch as ended
    root->isEnd = true;
    return true;
}


bool search(TrieNode* root, const char* key)
{
    if (!root || !key) return false;

    while (*key)
    {
        // try to find the key, if fails then false
        root = findChild(root, (unsigned char)*key++);
        if (!root) return false;
    }
    // only true if the branch ends -> if not its just prefix match
    return root->isEnd;
}


// free memory
void clearTrie(TrieNode* root)
{
    if (!root) return;

    while (root->children)
    {
        TrieNode* child = root->children;
        root->children = child->nextSibling;
        clearTrie(child);
    }
    free(root);
}


TrieNode* initializeDictionary(void)
{
    FILE* file = fopen("data/words.txt", "r");
    if (!file) return NULL;

    // allocate memory for trie
    TrieNode* root = calloc(1, sizeof(*root));
    if (!root)
    {
        fclose(file);
        return NULL;
    }

    char* line = NULL;
    size_t capacity = 0;
    bool successFlag = true;
    while (getline(&line, &capacity, file) != -1)
    {
        line[strcspn(line, "\r\n")] = '\0';
        if (line[0] && !insert(root, line))
        {
            successFlag = false;
            break;
        }
    }

    free(line);
    if (!feof(file) || ferror(file)) successFlag = false;
    if (fclose(file) != 0) successFlag = false;
    if (!successFlag)
    {
        clearTrie(root);
        return NULL;
    }
    return root;
}


// weight is length of the string match cubed
static double wordWeight(size_t length)
{
    double weight = (double) length;
    return weight * weight * weight; // return strong weight if the match is longer than 3 letters
}


// scores string based on dictionary 
// looks for highest score from every combination of non overlapping words 
double evaluateString(TrieNode* dictionary, const unsigned char* testString)
{
    if (!dictionary || !testString) return 0;

    size_t len = strlen((const char*)testString);
    double* dp = (double*) calloc(len + 1, sizeof(double));
    size_t* coveredChars = (size_t*)calloc(len + 1, sizeof(size_t));
    if (!dp || !coveredChars) {
        free(dp);
        free(coveredChars);
        return 0.0;
    }

    // for every letter in the string
    for (size_t i = 0; i < len; i++)
    {
        // gaps between words are skipped (best possible score for dp[i] = dp[i + 1])
        if (dp[i] > dp[i + 1] || (dp[i] == dp[i + 1] && coveredChars[i] > coveredChars[i + 1]))
        {
            dp[i + 1] = dp[i];
            coveredChars[i + 1] = coveredChars[i];
        }

        // find words from dictionary starting at position i
        // matches words of length j
        TrieNode* node = dictionary;
        for (size_t j = i; j < len; j++)
        {
            unsigned char byte = testString[j];
            if (byte >= 'A' && byte <= 'Z') byte = (unsigned char)(byte + ('a' - 'A'));

            node = findChild(node, byte);
            if (!node) break;

            size_t matchLen = j - i + 1;
            // accepts matches if the word ended and its >= 3 characters long
            if (node->isEnd && matchLen >= 3)
            {
                double candidateScore = dp[i] + wordWeight(matchLen);
                size_t candidateCoverage = coveredChars[i] + matchLen;

                // if current score is higher, update the dp array
                if (candidateScore > dp[j + 1])
                {
                    dp[j + 1] = candidateScore;
                    coveredChars[j + 1] = candidateCoverage;
                }
            }
        }
    }

    double coverage = (double)coveredChars[len] / (double)len;
    // normalize the score dividing by length to prevent longer strings from having an advantage
    // multiply by coverage ratio square to penalize not having full coverage (gaps between words)
    double score = (dp[len] / (double)len) * (coverage * coverage);

    free(dp);
    free(coveredChars);

    if (!isfinite(score)) return 0.0;
    return score;
}


// static function for qsort
static int compareScores(const void* left, const void* right)
{
    const Result* a = left;
    const Result* b = right;
    if (a->score != b->score)
        return a->score > b->score ? -1 : 1;
    return b->valid - a->valid;
}


Result* evaluateResults(Result* results)
{
    if (!results) return NULL;

    TrieNode* dictionary = initializeDictionary();
    if (!dictionary) return NULL;

    for (size_t i = 0; i < TOTAL_RESULTS; i++)
    {
        Result* result = &results[i];
        result->score = result->valid ? evaluateString(dictionary, result->output) : 0;
    }
    clearTrie(dictionary);

    // sorts the results based on the score
    qsort(results, TOTAL_RESULTS, sizeof(*results), compareScores);
    return results;
}
