#ifndef CRYPTID_EVALUATOR_H
#define CRYPTID_EVALUATOR_H

#include <stdbool.h>
#include "decoder.h"

// linked list of siblings and children
typedef struct TrieNode {
    struct TrieNode* children;
    struct TrieNode* nextSibling;
    unsigned char value;
    bool isEnd;
} TrieNode;

Result* evaluateResults(Result* results);

#endif
