def count_words(s):
    return len(s.split(" "))


def longest(s):
    return max(s.split(), key=len)
